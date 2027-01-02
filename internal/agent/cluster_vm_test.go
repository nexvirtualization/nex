// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func clusterVMTestSpec(id, host string) *protocol.VMCreateSpec {
	return &protocol.VMCreateSpec{
		ID: id, ClusterID: "cluster-1", HostID: host, Name: "Shared guest", GuestOS: "linux",
		CPU: protocol.VMCPU{Count: 1, Model: "host-model"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512},
		Disks: []protocol.VMDisk{{StorageID: "repo-1", Name: "disk", SizeGiB: 1, Bus: "virtio", BootOrder: 1}}, Boot: protocol.VMBoot{Firmware: "bios"},
		Folder: protocol.StorageFolder("Shared guest", id),
	}
}

func writeClusterVMSnapshotTestStorage(t *testing.T, s *Store) {
	t.Helper()
	repo := labSharedStorage(t)
	repo.ClusterID, repo.HostID = s.State.ClusterID, s.State.HostID
	writeAppliedClusterStorage(t, s, repo)
}

// keepNoFileRecoveryRecords makes every NFS, SMB, local and ZFS repository keep no recovery
// record, for tests of snapshot and replica behaviour whose VMs have no layout to record.
func keepNoFileRecoveryRecords(t *testing.T) {
	t.Helper()
	setAgentSeam(t, &clusterFileRecordLocation, func(protocol.StorageRegistration) (vmhost.FileRecoveryLocation, error) {
		return vmhost.FileRecoveryLocation{}, errors.New("the test repository keeps no recovery record")
	})
}

// placementPeer supplies the selected member's authenticated native-preflight
// endpoint for owner-record tests. It echoes the request and supplied storage;
// native validation itself is covered by placement_test and vmhost tests.
func placementPeer(t *testing.T, master, member *Store, storage ...protocol.StorageRegistration) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == clusterVMMigratePath {
			ClusterVMMigrateHandler(member).ServeHTTP(w, r)
			return
		}
		if _, err := AuthenticateClusterMaster(member, r); err != nil {
			http.Error(w, "master rejected", http.StatusUnauthorized)
			return
		}
		var request clusterPlacementRequest
		if json.NewDecoder(r.Body).Decode(&request) != nil || request.Command.VM == nil {
			http.Error(w, "bad placement", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(clusterPlacementReply{Generation: request.Generation, OperationID: request.OperationID, VMID: request.Command.VM.ID, VM: *request.Command.VM, Storage: storage, Accepted: true})
	}))
	config, err := ClusterPeerTLSConfig(member)
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	if err = AdvertiseClusterPeerOrigin(context.Background(), member, server.URL); err != nil {
		t.Fatal(err)
	}
}

func TestManagedVMChecksReady(t *testing.T) {
	for _, tc := range []struct {
		name   string
		checks []protocol.Check
		want   bool
	}{
		{name: "empty", want: false},
		{name: "healthy", checks: []protocol.Check{{Status: "healthy"}}, want: true},
		{name: "passed", checks: []protocol.Check{{Status: "passed"}}, want: true},
		{name: "unknown", checks: []protocol.Check{{Status: "unknown"}}, want: false},
		{name: "failed", checks: []protocol.Check{{Status: "failed"}}, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := managedVMChecksReady(tc.checks); got != tc.want {
				t.Fatalf("managedVMChecksReady(%#v) = %v, want %v", tc.checks, got, tc.want)
			}
		})
	}
}

func TestClaimClusterVMAutostartAttemptIsDurablePerBoot(t *testing.T) {
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := makeStateGroups(stateDir); err != nil {
		t.Fatal(err)
	}
	const vmID = "11111111-1111-4111-8111-111111111111"
	setClusterVMAutostartBootID(t, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")

	if claimed, err := ClaimClusterVMAutostartAttempt(stateDir, vmID); err != nil || !claimed {
		t.Fatalf("first boot claim = %v, %v", claimed, err)
	}
	// A new agent process gets no in-memory state. The durable boot marker must
	// still suppress the same-boot reconciliation.
	if claimed, err := ClaimClusterVMAutostartAttempt(stateDir, vmID); err != nil || claimed {
		t.Fatalf("same boot restart claim = %v, %v", claimed, err)
	}
	setClusterVMAutostartBootID(t, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
	if claimed, err := ClaimClusterVMAutostartAttempt(stateDir, vmID); err != nil || !claimed {
		t.Fatalf("new boot claim = %v, %v", claimed, err)
	}
}

func TestClaimClusterVMAutostartAttemptConcurrentOnlyOneClaims(t *testing.T) {
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := makeStateGroups(stateDir); err != nil {
		t.Fatal(err)
	}
	const vmID = "11111111-1111-4111-8111-111111111111"
	setClusterVMAutostartBootID(t, "cccccccc-cccc-4ccc-8ccc-cccccccccccc")

	const callers = 16
	results := make(chan bool, callers)
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			claimed, err := ClaimClusterVMAutostartAttempt(stateDir, vmID)
			results <- claimed
			errs <- err
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	claims := 0
	for claimed := range results {
		if claimed {
			claims++
		}
	}
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent claim: %v", err)
		}
	}
	if claims != 1 {
		t.Fatalf("concurrent claims = %d, want 1", claims)
	}
}

func TestClaimClusterVMAutostartAttemptRefusesUnsafeState(t *testing.T) {
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := makeStateGroups(stateDir); err != nil {
		t.Fatal(err)
	}
	const vmID = "11111111-1111-4111-8111-111111111111"
	const bootID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	setClusterVMAutostartBootID(t, bootID)
	if claimed, err := ClaimClusterVMAutostartAttempt(stateDir, "not-a-uuid"); err == nil || claimed {
		t.Fatalf("invalid VM claim = %v, %v", claimed, err)
	}
	dir := filepath.Join(stateDir, "cluster/vm-autostart-attempts")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, vmID+"-"+bootID+".json")
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if claimed, err := ClaimClusterVMAutostartAttempt(stateDir, vmID); err == nil || claimed {
		t.Fatalf("malformed private claim = %v, %v", claimed, err)
	}
	if err := os.WriteFile(path, []byte(`{"vm_id":"`+vmID+`","boot_id":"`+bootID+`"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if claimed, err := ClaimClusterVMAutostartAttempt(stateDir, vmID); err == nil || claimed {
		t.Fatalf("non-private claim = %v, %v", claimed, err)
	}
}

func TestClaimClusterVMAutostartAttemptRefusesForeignOwner(t *testing.T) {
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := makeStateGroups(stateDir); err != nil {
		t.Fatal(err)
	}
	const vmID = "11111111-1111-4111-8111-111111111111"
	const bootID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	setClusterVMAutostartBootID(t, bootID)
	if claimed, err := ClaimClusterVMAutostartAttempt(stateDir, vmID); err != nil || !claimed {
		t.Fatalf("initial claim = %v, %v", claimed, err)
	}
	path := filepath.Join(stateDir, "cluster/vm-autostart-attempts", vmID+"-"+bootID+".json")
	if os.Geteuid() == 0 {
		if err := os.Chown(path, 1, -1); err != nil {
			t.Fatal(err)
		}
		if claimed, err := ClaimClusterVMAutostartAttempt(stateDir, vmID); err == nil || claimed {
			t.Fatalf("foreign marker claim = %v, %v", claimed, err)
		}
		return
	}
	// Non-root test processes cannot chown to a foreign UID. Exercise the same
	// ownership predicate used for both Lstat and Fstat instead of skipping it.
	setClusterVMAutostartOwner(t, func(uint32) bool { return false })
	if _, err := clusterVMAutostartAttemptExists(path, vmID, bootID); err == nil {
		t.Fatal("controlled foreign marker owner was accepted")
	}
	if claimed, err := ClaimClusterVMAutostartAttempt(stateDir, vmID); err == nil || claimed {
		t.Fatalf("controlled foreign state directory claim = %v, %v", claimed, err)
	}
}

func setClusterVMAutostartBootID(t *testing.T, bootID string) {
	t.Helper()
	setAgentSeam(t, &clusterVMAutostartBootID, func() (string, error) { return bootID, nil })
}

func setClusterVMAutostartOwner(t *testing.T, owner func(uint32) bool) {
	t.Helper()
	setAgentSeam(t, &clusterVMAutostartOwner, owner)
}

// autostartFixture writes one local-storage and one shared-storage managed VM, each with the
// requested autostart intent, into a real managed journal this host's own projection reads.
func autostartFixture(t *testing.T, s *Store, localAutostart, sharedAutostart bool) (local, shared protocol.VMCreateSpec) {
	t.Helper()
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, value any) {
		t.Helper()
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, name+".json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	localRepo := protocol.StorageRegistration{ID: "local-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Name: "local", Path: t.TempDir(), Kind: protocol.StorageKindLocal, Generation: 1}
	sharedRepo := protocol.StorageRegistration{ID: "repo-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Name: "shared", Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports", Directory: "guests"}}, Generation: 1}
	for _, repo := range []protocol.StorageRegistration{localRepo, sharedRepo} {
		write("register-"+repo.ID, map[string]any{
			"command":         protocol.Command{OperationID: "register-" + repo.ID, Kind: "storage-register", Storage: &repo},
			"result":          protocol.Result{OperationID: "register-" + repo.ID, Status: "succeeded"},
			"applied_storage": repo,
		})
	}
	local = *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	local.ClusterID, local.Name, local.Autostart = s.State.ClusterID, "Local guest", localAutostart
	local.Disks[0].StorageID = localRepo.ID
	shared = *clusterVMTestSpec("22222222-2222-4222-8222-222222222222", s.State.HostID)
	shared.ClusterID, shared.Autostart = s.State.ClusterID, sharedAutostart
	shared.Disks[0].StorageID = sharedRepo.ID
	for _, vm := range []protocol.VMCreateSpec{local, shared} {
		write("create-"+vm.ID, map[string]any{
			"command": protocol.Command{OperationID: "create-" + vm.ID, Kind: "vm-create", VM: &vm},
			"result":  protocol.Result{OperationID: "create-" + vm.ID, Status: "succeeded"},
		})
	}
	return local, shared
}

// autostartVirsh stands in for libvirt: both fixture domains are defined and shut off. It
// records each invocation without the leading --connect pair, so a test can read back exactly
// which guest Core asked libvirt to start rather than which flag it set.
// sharedVMFixtureIdentity gives autostartFixture's shared repository the identity a master checks.
func sharedVMFixtureIdentity(t *testing.T, s *Store) {
	t.Helper()
	if err := os.Remove(filepath.Join(s.dir, vmhost.JournalDir, "register-repo-1.json")); err != nil {
		t.Fatal(err)
	}
	writeClusterVMSnapshotTestStorage(t, s)
}

func autostartVirsh(t *testing.T, ids ...string) func() []string {
	return autostartVirshWithFlag(t, "Autostart: disable", ids...)
}

func autostartVirshWithFlag(t *testing.T, dominfo string, ids ...string) func() []string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "virsh.log")
	script := "#!/bin/sh\nshift 2\nprintf '%s\\n' \"$*\" >> " + log + "\ncase \"$1\" in\n  checkpoint-list) echo ;;\n  list) printf '%s\\n' " + strings.Join(ids, " ") + " ;;\n  domstate) printf '%s\\n' \"${NEX_TEST_STATE:-shut off}\" ;;\n  dominfo) printf '%s\\n' '" + dominfo + "' ;;\nesac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func() []string {
		b, err := os.ReadFile(log)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}
}

func autostartAttempted(t *testing.T, s *Store, vmID, bootID string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(s.dir, "cluster/vm-autostart-attempts", vmID+"-"+bootID+".json"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

// Local-storage autostart must use the same durable owner admission as API starts;
// a pending recovery blocks it before the native start reaches libvirt.
func TestAutostartPassRequiresOwnerAdmissionForLocalStorageGuests(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
	local, shared := autostartFixture(t, s, true, false)
	virshLog := autostartVirsh(t, "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222")
	record := clusterVMRecord{ClusterID: s.State.ClusterID, VMID: local.ID, HostID: s.State.HostID, State: "stopped", Epoch: 1, Spec: local}
	reservation, err := clusterVMRecoveryReservationFor(record, "recovery-1", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := reserveClusterVMRecovery(&record, reservation); err != nil {
		t.Fatal(err)
	}
	descriptor := snapshotDescriptorForTest(reservation, "before-upgrade", "")
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(local)
	if err != nil {
		t.Fatal(err)
	}
	descriptor.Dependencies = &dependencies
	record.PendingSnapshot = &descriptor
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
		t.Fatal(err)
	}
	const boot = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	setClusterVMAutostartBootID(t, boot)

	if reason := ReconcileClusterVMAutostart(context.Background(), s); reason != "" {
		t.Fatalf("the autostart pass did not run: %q", reason)
	}
	if autostartAttempted(t, s, local.ID, boot) {
		t.Fatal("a refused admission spent the guest's boot attempt")
	}
	if slices.Contains(virshLog(), "start "+local.ID) {
		t.Fatal("a local-storage autostart crossed pending recovery authority")
	}
	if autostartAttempted(t, s, shared.ID, boot) {
		t.Fatal("the pass claimed a boot attempt for a guest that did not ask for autostart")
	}
	// The refusal stands, so the retry on the next pass must not start the guest either.
	if reason := ReconcileClusterVMAutostart(context.Background(), s); reason != "" {
		t.Fatalf("the second pass did not run: %q", reason)
	}
	if slices.Contains(virshLog(), "start "+local.ID) {
		t.Fatal("a second autostart pass bypassed the owner recovery fence")
	}
}

func TestAutostartPassSkipsVMWhenNativeSuppressionIsUnconfirmed(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
	local, shared := autostartFixture(t, s, true, false)
	if err := clusterVMLocal(s, local.ID, "define", nil, true, &local, nil); err != nil {
		t.Fatal(err)
	}
	virshLog := autostartVirshWithFlag(t, "Autostart: enable", local.ID, shared.ID)
	const boot = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	setClusterVMAutostartBootID(t, boot)
	if reason := ReconcileClusterVMAutostart(context.Background(), s); reason != "" {
		t.Fatalf("the autostart pass did not run: %q", reason)
	}
	if slices.Contains(virshLog(), "start "+local.ID) {
		t.Fatal("Core started a VM whose native autostart suppression was not confirmed")
	}
	if autostartAttempted(t, s, local.ID, boot) {
		t.Fatal("failed suppression spent the VM's boot attempt")
	}
}

func TestClusterAdmissionDoesNotClassifyUnmanagedAppliancePowerAsClusterVM(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
	command := protocol.Command{OperationID: "appliance-start", Kind: "vm-power", Power: &protocol.VMPowerRequest{
		VMID: "33333333-3333-4333-8333-333333333333", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Action: "start",
	}}
	if _, err := AdmitClusterVMExecution(context.Background(), s, command); err != nil {
		t.Fatalf("unmanaged appliance power was sent through cluster VM owner admission: %v", err)
	}
}

func TestLocalStorageStartUsesRecoveryAdmissionWhileEmergencyStopSkipsMaster(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
	local, shared := autostartFixture(t, s, false, false)
	virshLog := autostartVirsh(t, local.ID, shared.ID)
	record := clusterVMRecord{ClusterID: s.State.ClusterID, VMID: local.ID, HostID: s.State.HostID, State: "stopped", Epoch: 2, Spec: local}
	reservation, err := clusterVMRecoveryReservationFor(record, "snapshot-1", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := reserveClusterVMRecovery(&record, reservation); err != nil {
		t.Fatal(err)
	}
	descriptor := snapshotDescriptorForTest(reservation, "before-upgrade", "")
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(local)
	if err != nil {
		t.Fatal(err)
	}
	descriptor.Dependencies = &dependencies
	record.PendingSnapshot = &descriptor
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
		t.Fatal(err)
	}
	start := protocol.Command{OperationID: "start-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: local.ID, ClusterID: s.State.ClusterID, HostID: s.State.HostID, Action: "start"}}
	if _, err := AdmitClusterVMExecution(context.Background(), s, start); err == nil {
		t.Fatalf("local-storage start bypassed pending recovery admission: %v", err)
	}
	if slices.Contains(virshLog(), "start "+local.ID) {
		t.Fatal("pending recovery reached native VM start")
	}
	// The same host must still be able to reduce power when the master is gone.
	maintenanceMembership(t, s, "host-b",
		maintenanceMember("host-a", false),
		protocol.ClusterMember{HostID: "host-b", Hostname: "host-b", CertificateSHA256: strings.Repeat("b", 64), Generation: 4, Status: "ready", PeerOrigin: "https://127.0.0.1:1"},
	)
	stop := start
	stop.OperationID, stop.Power.Action = "stop-1", "force-stop"
	if _, err := AdmitClusterVMExecution(context.Background(), s, stop); err != nil {
		t.Fatalf("emergency stop depended on an unreachable master: %v", err)
	}
}

// While the host is drained no attempt is made and no boot claim is spent, so the attempt is
// still available once the drain clears. A restricted host still autostarts its local guests
// (TestRestrictedAutostartStartsOnlyLocalGuests).
func TestAutostartPassMakesNoLocalAttemptWhileDrained(t *testing.T) {
	for _, tc := range []struct {
		name    string
		arrange func(*testing.T, *Store)
		reason  string
	}{
		{"drained", func(t *testing.T, s *Store) {
			maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", true))
		}, "maintenance mode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := peerStore(t, "host-a", "cluster-1")
			tc.arrange(t, s)
			local, _ := autostartFixture(t, s, true, false)
			virshLog := autostartVirsh(t, "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222")
			const boot = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
			setClusterVMAutostartBootID(t, boot)

			if reason := ReconcileClusterVMAutostart(context.Background(), s); !strings.Contains(reason, tc.reason) {
				t.Fatalf("the pass reported %q", reason)
			}
			if autostartAttempted(t, s, local.ID, boot) {
				t.Fatal("a local-storage guest's boot attempt was spent while the host could not start it")
			}
			if slices.Contains(virshLog(), "start "+local.ID) {
				t.Fatalf("a guest was started on a host that must start none: %q", virshLog())
			}
		})
	}
}

func TestClusterVMOnSharedStorageSeparatesLocalFromShared(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	local, shared := autostartFixture(t, s, true, true)
	autostartVirsh(t, "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222")
	managed, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(context.Background())
	if !managedVMChecksReady(checks) {
		t.Fatalf("managed observations are not ready: %#v", checks)
	}
	if clusterVMOnSharedStorage(managed, local) {
		t.Fatal("a guest on a local repository was classed as shared, so it would wait for a master permit")
	}
	if !clusterVMOnSharedStorage(managed, shared) {
		t.Fatal("a guest on an NFS repository was classed as local, so it would start with no master admission")
	}
}

func TestClusterVMExecutionRetainsOwnerAcrossStopAndRejectsSecondHost(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	const vm = "11111111-1111-4111-8111-111111111111"
	if err := clusterVMLocal(s, vm, "define", nil, true, clusterVMTestSpec(vm, "host-a"), nil); err != nil {
		t.Fatal(err)
	}
	permit := ""
	epoch := uint64(0)
	if err := clusterVMLocalBound(s, vm, "start", "start-1", 0, &permit, false, nil, &epoch); err != nil || len(permit) != 64 || epoch != 2 {
		t.Fatalf("first start = %q epoch %d, %v", permit, epoch, err)
	}
	if err := clusterVMLocalBound(s, vm, "start", "start-2", 0, nil, false, nil, nil); err == nil {
		t.Fatal("second start admitted while first is unresolved")
	}
	if err := clusterVMLocalBound(s, vm, "start", "start-1", 0, nil, false, nil, nil); err == nil {
		t.Fatal("replayed start admission issued a second permit while the first outcome was unresolved")
	}
	if err := clusterVMLocalBound(s, vm, "stopped", "start-1", epoch, nil, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	// Simulate a stale second Core reaching the same durable master state.  A confirmed
	// stop changes execution state only; it never transfers placement to a new host.
	s.State.HostID = "host-b"
	if err := clusterVMLocal(s, vm, "define", nil, true, clusterVMTestSpec(vm, "host-b"), nil); err == nil {
		t.Fatal("second host claimed stopped VM")
	}
	if err := clusterVMLocalBound(s, vm, "start", "start-3", 0, nil, false, nil, nil); err == nil {
		t.Fatal("second host started stopped VM")
	}
}

func TestClusterVMUpdateReservationCommitsOnlyExactJournalEvidence(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	const vm = "11111111-1111-4111-8111-111111111111"
	previous := clusterVMTestSpec(vm, "host-a")
	if err := clusterVMLocal(s, vm, "define", nil, true, previous, nil); err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocalBound(s, vm, "start", "start-4", 0, nil, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocalBound(s, vm, "running", "start-4", 2, nil, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	next := *previous
	next.Revision, next.Autostart = 1, true
	invalid := next
	invalid.Disks = append([]protocol.VMDisk(nil), next.Disks...)
	invalid.Disks = append(invalid.Disks, protocol.VMDisk{StorageID: "bad/id", Name: "bad", SizeGiB: 1, Bus: "virtio"})
	if err := clusterVMLocalUpdate(s, vm, "update-reserve", "update-invalid", previous, &invalid, nil); err == nil {
		t.Fatal("pre-journal invalid disk reference reserved a cluster update")
	}
	state, err := loadClusterVMs(s)
	if err != nil || state.VMs[vm].PendingUpdate != nil {
		t.Fatalf("invalid update left a pending owner record: %#v %v", state.VMs[vm], err)
	}
	if err := clusterVMLocalUpdate(s, vm, "update-reserve", "update-1", previous, &next, nil); err != nil {
		t.Fatalf("reserve exact next revision: %v", err)
	}
	state, err = loadClusterVMs(s)
	if err != nil || state.VMs[vm].PendingUpdate == nil || !clusterVMRecordMatchesSpec(state.VMs[vm], *previous) {
		t.Fatalf("reservation changed committed definition: %#v %v", state.VMs[vm], err)
	}
	if err := clusterVMLocal(s, vm, "stop", nil, false, nil, nil); err == nil {
		t.Fatal("pending update allowed a power transition")
	}
	changed := next
	changed.Description = "different"
	if err := clusterVMLocalUpdate(s, vm, "update-reserve", "update-2", previous, &changed, nil); err == nil {
		t.Fatal("second update was admitted while exact prior outcome is pending")
	}
	bad := vmhost.VMUpdateEvidence{OperationID: "update-1", Status: "succeeded", Previous: *previous, Current: changed}
	if err := clusterVMLocalUpdate(s, vm, "update-commit", "update-1", nil, nil, &bad); err == nil {
		t.Fatal("mismatched journal evidence committed a pending update")
	}
	good := vmhost.VMUpdateEvidence{OperationID: "update-1", Status: "succeeded", Previous: *previous, Current: next}
	if err := clusterVMLocalUpdate(s, vm, "update-commit", "update-1", nil, nil, &good); err != nil {
		t.Fatalf("matching journal evidence did not commit: %v", err)
	}
	state, err = loadClusterVMs(s)
	if err != nil || !clusterVMRecordMatchesSpec(state.VMs[vm], next) || !state.VMs[vm].Autostart || state.VMs[vm].PendingUpdate != nil {
		t.Fatalf("committed update state = %#v %v", state.VMs[vm], err)
	}
	if err := clusterVMLocal(s, vm, "reboot", nil, false, nil, nil); err != nil {
		t.Fatalf("owner reboot was not admitted: %v", err)
	}
	if err := clusterVMLocal(s, vm, "force-reboot", nil, false, nil, nil); err != nil {
		t.Fatalf("owner force-reboot was not admitted: %v", err)
	}
	// Waking a guest asleep in ACPI S3 is not a second execution; the running
	// record keeps its state and epoch, and a stopped record has nothing to wake.
	epochBefore := mustLoadClusterVMs(t, s).VMs[vm].Epoch
	if err := clusterVMLocal(s, vm, "wake", nil, false, nil, nil); err != nil {
		t.Fatalf("owner wake was not admitted: %v", err)
	}
	if after := mustLoadClusterVMs(t, s).VMs[vm]; after.State != "running" || after.Epoch != epochBefore {
		t.Fatalf("wake changed the execution record: %+v", after)
	}
	if err := clusterVMLocal(s, vm, "media", nil, false, nil, nil); err != nil {
		t.Fatalf("owner media action was not admitted: %v", err)
	}
	failed := next
	failed.Revision = 2
	if err := clusterVMLocalUpdate(s, vm, "update-reserve", "update-failed", &next, &failed, nil); err != nil {
		t.Fatal(err)
	}
	// A precise failed/unapplied journal proof releases the reservation; a
	// timeout-style ambiguous outcome does not.
	failedEvidence := vmhost.VMUpdateEvidence{OperationID: "update-failed", Status: "failed", Previous: next, Current: failed}
	if err := clusterVMLocalUpdate(s, vm, "update-abort", "update-failed", nil, nil, &failedEvidence); err != nil {
		t.Fatalf("definitely failed update did not release pending owner state: %v", err)
	}
	if err := clusterVMLocal(s, vm, "stop", nil, false, nil, nil); err != nil {
		t.Fatalf("definitely failed update left power blocked: %v", err)
	}
	if err := clusterVMLocalUpdate(s, vm, "update-reserve", "update-ambiguous", &next, &failed, nil); err != nil {
		t.Fatal(err)
	}
	ambiguous := failedEvidence
	ambiguous.OperationID, ambiguous.Status = "update-ambiguous", "needs_attention"
	if err := clusterVMLocalUpdate(s, vm, "update-abort", "update-ambiguous", nil, nil, &ambiguous); err == nil {
		t.Fatal("ambiguous update outcome released pending owner state")
	}
	if err := clusterVMLocal(s, vm, "stop", nil, false, nil, nil); err == nil {
		t.Fatal("ambiguous update outcome allowed power transition")
	}
	s.State.HostID = "host-b"
	if err := clusterVMLocal(s, vm, "reboot", nil, false, nil, nil); err == nil {
		t.Fatal("foreign Core reboot was admitted")
	}
	if err := clusterVMLocal(s, vm, "force-reboot", nil, false, nil, nil); err == nil {
		t.Fatal("foreign Core force-reboot was admitted")
	}
	if err := clusterVMLocal(s, vm, "media", nil, false, nil, nil); err == nil {
		t.Fatal("foreign Core media action was admitted")
	}
}

// A VM moved here is journaled under its move's ID; that entry is a step of the master's
// cluster-migrate operation and never reaches the Controller as a vm-update of its own.
func TestMovedInVMIsNotReportedAsAVMUpdate(t *testing.T) {
	s := peerStore(t, "member-1", "cluster-1")
	moved := protocol.ManagedOutcome{OperationID: vmhost.MigrationJournalID("move-1"), Kind: "vm-update", ID: labVMA, Status: "succeeded"}
	if got := confirmClusterVMUpdateOutcomes(context.Background(), s, commandOutcomes(s.State.Journal, []protocol.ManagedOutcome{moved}), nil); len(got) != 0 {
		t.Fatalf("moved-in VM reported as an operation: %+v", got)
	}
}

func TestClusterVMUpdateOutcomeRequiresMasterConfirmationAfterLocalSuccess(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	const vmID = "11111111-1111-4111-8111-111111111111"
	previous := clusterVMTestSpec(vmID, "host-a")
	previous.CPU.Model, previous.CPU.Nested = "host-passthrough", ptr(true)
	if err := clusterVMLocal(s, vmID, "define", nil, true, previous, nil); err != nil {
		t.Fatal(err)
	}
	next := *previous
	next.Revision, next.Autostart = 1, true
	if err := clusterVMLocalUpdate(s, vmID, "update-reserve", "update-1", previous, &next, nil); err != nil {
		t.Fatal(err)
	}
	evidence := vmhost.VMUpdateEvidence{OperationID: "update-1", Status: "succeeded", Previous: *previous, Current: next}
	if err := clusterVMLocalUpdate(s, vmID, "update-commit", "update-1", nil, nil, &evidence); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{OperationID: "update-1", Kind: "vm-update", VM: &next}
	writeJournaledCommand(t, s, command)
	// The older client's original command omits the setting Core kept in the managed journal.
	raw := next
	raw.CPU.Nested = nil
	command.VM = &raw
	s.State.Journal[command.OperationID] = JournalEntry{Command: &command, Status: "needs_attention"}
	sharedStorage := []protocol.StorageRegistration{{ID: "repo-1", Kind: protocol.StorageKindNFS}}
	got := confirmClusterVMUpdateOutcomes(context.Background(), s, []protocol.ManagedOutcome{{OperationID: command.OperationID, Kind: command.Kind, ID: vmID, Status: "succeeded"}}, sharedStorage)
	if got[0].Status != "succeeded" || s.State.Journal[command.OperationID].Status != "succeeded" {
		t.Fatalf("exact durable master update did not settle local outcome: %+v %#v", got, s.State.Journal[command.OperationID])
	}
	// The same native journal success is never enough by itself. A record whose
	// exact revision is no longer master-owned is not reported successful; while
	// its worker still owns completion the operation stays in progress.
	other := *previous
	other.Revision = 2
	command.OperationID, command.VM = "update-2", &other
	s.State.Journal[command.OperationID] = JournalEntry{Command: &command, Status: "pending"}
	got = confirmClusterVMUpdateOutcomes(context.Background(), s, []protocol.ManagedOutcome{{OperationID: command.OperationID, Kind: command.Kind, ID: vmID, Status: "succeeded"}}, sharedStorage)
	if got[0].Status != "queued" {
		t.Fatalf("unconfirmed local update was not left in progress: %+v", got)
	}
	if s.State.Journal[command.OperationID].Status != "pending" {
		t.Fatal("unconfirmed report altered the durable command result")
	}
	// A local-only update has no cluster owner record. A crash between its native
	// success and managed-worker completion must not manufacture a peer check or
	// turn it into a cluster-level needs_attention outcome.
	local := *previous
	local.ID, local.Revision = "22222222-1111-4111-8111-111111111111", 1
	local.Disks[0].StorageID = "local-repo"
	command = protocol.Command{OperationID: "local-update", Kind: "vm-update", VM: &local}
	s.State.Journal[command.OperationID] = JournalEntry{Command: &command, Status: "pending"}
	got = confirmClusterVMUpdateOutcomes(context.Background(), s, []protocol.ManagedOutcome{{OperationID: command.OperationID, Kind: command.Kind, ID: local.ID, Status: "succeeded"}}, sharedStorage)
	if got[0].Status != "succeeded" || s.State.Journal[command.OperationID].Status != "pending" {
		t.Fatalf("local-only update was incorrectly cluster-gated: %+v %#v", got, s.State.Journal[command.OperationID])
	}
}

func TestClusterVMFailedSharedToLocalOutcomeAbortsPendingReservation(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	previous := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	attempted := *previous
	attempted.Revision = 1
	attempted.Disks = append([]protocol.VMDisk(nil), previous.Disks...)
	attempted.Disks[0].StorageID = "local-repo"
	if err := clusterVMLocal(s, previous.ID, "define", nil, true, previous, nil); err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocalUpdate(s, previous.ID, "update-reserve", "update-failed", previous, &attempted, nil); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, journal := range map[string]any{
		"create.json":        map[string]any{"command": protocol.Command{OperationID: "create", Kind: "vm-create", VM: previous}, "result": protocol.Result{OperationID: "create", Status: "succeeded"}},
		"update-failed.json": map[string]any{"command": protocol.Command{OperationID: "update-failed", Kind: "vm-update", VM: &attempted}, "result": protocol.Result{OperationID: "update-failed", Status: "failed"}, "stage": "validating"},
	} {
		b, err := json.Marshal(journal)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	command := protocol.Command{OperationID: "update-failed", Kind: "vm-update", VM: &attempted}
	s.State.Journal[command.OperationID] = JournalEntry{Command: &command, Status: "pending"}
	sharedStorage := []protocol.StorageRegistration{{ID: "repo-1", Kind: protocol.StorageKindNFS}}
	if evidence, err := vmhost.NewManaged(dir).FailedVMUpdateEvidence(context.Background(), attempted.ID, command.OperationID, attempted); err != nil {
		t.Fatalf("failed evidence setup: %v", err)
	} else if !reflect.DeepEqual(evidence.Previous, *previous) {
		t.Fatalf("failed evidence predecessor = %#v", evidence)
	}
	got := confirmClusterVMUpdateOutcomes(context.Background(), s, []protocol.ManagedOutcome{{OperationID: command.OperationID, Kind: command.Kind, ID: attempted.ID, Status: "failed"}}, sharedStorage)
	if got[0].Status != "failed" || s.State.Journal[command.OperationID].Status != "failed" {
		t.Fatalf("failed shared-to-local update remained unconfirmed: %+v %#v", got, s.State.Journal[command.OperationID])
	}
	state, err := loadClusterVMs(s)
	if err != nil || state.VMs[attempted.ID].PendingUpdate != nil || !clusterVMRecordMatchesSpec(state.VMs[attempted.ID], *previous) {
		t.Fatalf("failed shared-to-local update changed master definition or retained pending state: %#v %v", state.VMs[attempted.ID], err)
	}
}

func TestClusterVMRecoveryDefineBindsExactDurableSpec(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	const vm = "11111111-1111-4111-8111-111111111111"
	spec := clusterVMTestSpec(vm, "host-a")
	if err := clusterVMLocal(s, vm, "define", nil, true, spec, nil); err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocal(s, vm, "define", nil, false, spec, nil); err != nil {
		t.Fatalf("same durable spec rejected: %v", err)
	}
	changedRevision := *spec
	changedRevision.Revision = 1
	if err := clusterVMLocal(s, vm, "define", nil, false, &changedRevision, nil); err == nil {
		t.Fatal("changed revision matched durable owner record")
	}
	changedDisk := *spec
	changedDisk.Disks = append([]protocol.VMDisk(nil), spec.Disks...)
	changedDisk.Disks[0].StorageID = "repo-other"
	if err := clusterVMLocal(s, vm, "define", nil, false, &changedDisk, nil); err == nil {
		t.Fatal("changed disk matched durable owner record")
	}
	state, err := loadClusterVMs(s)
	if err != nil || !clusterVMRecordMatchesSpec(state.VMs[vm], *spec) {
		t.Fatalf("rejected recovery changed durable owner: %+v err=%v", state.VMs[vm], err)
	}
}

func TestClusterVMRecoveryPeerRejectsChangedDurableSpec(t *testing.T) {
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
	const vm = "11111111-1111-4111-8111-111111111111"
	spec := clusterVMTestSpec(vm, member.State.HostID)
	if err = clusterVMDefineRequestPeer(context.Background(), member, *spec, "create-recovery-peer"); err != nil {
		t.Fatal(err)
	}
	if err = clusterVMRequestPeer(context.Background(), member, vm, "define", nil, false, spec, nil); err != nil {
		t.Fatalf("matching peer recovery spec rejected: %v", err)
	}
	changed := *spec
	changed.Disks = append([]protocol.VMDisk(nil), spec.Disks...)
	changed.Disks[0].StorageID = "repo-other"
	if err = clusterVMRequestPeer(context.Background(), member, vm, "define", nil, false, &changed, nil); err == nil {
		t.Fatal("peer recovery accepted changed durable disk spec")
	}
}

func TestClusterVMUpdatePeerTransitionRequiresExactJournalEvidence(t *testing.T) {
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
		t.Fatal(err)
	}
	placementPeer(t, master, member)
	const vm = "11111111-1111-4111-8111-111111111111"
	previous := clusterVMTestSpec(vm, member.State.HostID)
	if err = clusterVMDefineRequestPeer(context.Background(), member, *previous, "create-update-peer"); err != nil {
		t.Fatal(err)
	}
	next := *previous
	next.Revision, next.Autostart = 1, true
	if err = clusterVMUpdateRequestPeer(context.Background(), member, vm, "update-reserve", "update-peer-1", previous, &next, nil); err != nil {
		t.Fatalf("peer reserve: %v", err)
	}
	if err = clusterVMUpdateRequestPeer(context.Background(), member, vm, "update-reserve", "update-peer-2", previous, &next, nil); err == nil || !strings.Contains(err.Error(), "has not finished yet (task update-peer-1)") {
		t.Fatalf("refusal of a second change does not name the first: %v", err)
	}
	state, err := loadClusterVMs(master)
	if err != nil || state.VMs[vm].PendingUpdate == nil || !clusterVMRecordMatchesSpec(state.VMs[vm], *previous) {
		t.Fatalf("master reserve state = %#v %v", state.VMs[vm], err)
	}
	bad := vmhost.VMUpdateEvidence{OperationID: "update-peer-1", Status: "succeeded", Previous: *previous, Current: *previous}
	if err = clusterVMUpdateRequestPeer(context.Background(), member, vm, "update-commit", "update-peer-1", nil, nil, &bad); err == nil {
		t.Fatal("peer committed mismatched update evidence")
	}
	good := vmhost.VMUpdateEvidence{OperationID: "update-peer-1", Status: "succeeded", Previous: *previous, Current: next}
	if err = clusterVMUpdateRequestPeer(context.Background(), member, vm, "update-commit", "update-peer-1", nil, nil, &good); err != nil {
		t.Fatalf("peer commit: %v", err)
	}
	state, err = loadClusterVMs(master)
	if err != nil || !clusterVMRecordMatchesSpec(state.VMs[vm], next) || state.VMs[vm].PendingUpdate != nil {
		t.Fatalf("master committed state = %#v %v", state.VMs[vm], err)
	}
	failed := next
	failed.Revision = 2
	if err = clusterVMUpdateRequestPeer(context.Background(), member, vm, "update-reserve", "update-peer-failed", &next, &failed, nil); err != nil {
		t.Fatalf("peer reserve for abort: %v", err)
	}
	failure := vmhost.VMUpdateEvidence{OperationID: "update-peer-failed", Status: "failed", Previous: next, Current: failed}
	if err = clusterVMUpdateRequestPeer(context.Background(), member, vm, "update-abort", "update-peer-failed", nil, nil, &failure); err != nil {
		t.Fatalf("peer exact failed abort: %v", err)
	}
	// A lost abort response may be retried; the master has already cleared the
	// pending record but returns the same exact acknowledgement, not a bare 200.
	if err = clusterVMUpdateRequestPeer(context.Background(), member, vm, "update-abort", "update-peer-failed", nil, nil, &failure); err != nil {
		t.Fatalf("peer lost-response abort retry: %v", err)
	}
	wrongFailure := failure
	wrongFailure.OperationID = "different-failed-operation"
	if err = clusterVMUpdateRequestPeer(context.Background(), member, vm, "update-abort", wrongFailure.OperationID, nil, nil, &wrongFailure); err == nil {
		t.Fatal("different failed update replay was accepted after abort")
	}
	state, err = loadClusterVMs(master)
	if err != nil || state.VMs[vm].PendingUpdate != nil || !clusterVMRecordMatchesSpec(state.VMs[vm], next) {
		t.Fatalf("master abort state = %#v %v", state.VMs[vm], err)
	}
}

func TestClusterVMFirstLocalToSharedUpdateSeedsOnlyExactMemberInventory(t *testing.T) {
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
		t.Fatal(err)
	}
	placementPeer(t, master, member)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	const vmID = "11111111-1111-4111-8111-111111111111"
	previous := clusterVMTestSpec(vmID, member.State.HostID)
	previous.Disks[0].StorageID = "local-repo"
	inv := clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
		master.State.HostID: {HostID: master.State.HostID, Generation: membership.Generation, Observed: map[string]string{}},
		member.State.HostID: {HostID: member.State.HostID, Generation: membership.Generation, VMs: []protocol.VMCreateSpec{*previous}, Observed: map[string]string{vmID: "shut off"}},
	}}
	if err = saveClusterVMs(master, inv); err != nil {
		t.Fatal(err)
	}
	next := *previous
	next.Revision, next.Disks = 1, append([]protocol.VMDisk(nil), previous.Disks...)
	next.Disks[0].StorageID = "repo-1"
	if err = clusterVMUpdateRequestPeer(context.Background(), member, vmID, "update-reserve", "first-shared", previous, &next, nil); err != nil {
		t.Fatalf("exact current member inventory did not seed first shared update: %v", err)
	}
	state, err := loadClusterVMs(master)
	if err != nil || state.VMs[vmID].PendingUpdate == nil || !clusterVMRecordMatchesSpec(state.VMs[vmID], *previous) {
		t.Fatalf("first shared seed state = %#v %v", state.VMs[vmID], err)
	}
	wrong := *previous
	wrong.Description = "unattested"
	if err = clusterVMUpdateRequestPeer(context.Background(), member, "22222222-1111-4111-8111-111111111111", "update-reserve", "bad-seed", &wrong, &next, nil); err == nil {
		t.Fatal("unattested prior definition seeded a cluster owner record")
	}
}

func TestClusterVMLocalFirstLocalToSharedUpdateSeedsExactInventory(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 1, Members: []protocol.ClusterMember{{HostID: "master-1", Hostname: "master-1", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
		t.Fatal(err)
	}
	previous := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "master-1")
	previous.Disks[0].StorageID = "local-repo"
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{"master-1": {HostID: "master-1", Generation: 1, VMs: []protocol.VMCreateSpec{*previous}, Observed: map[string]string{previous.ID: "shut off"}}}}); err != nil {
		t.Fatal(err)
	}
	next := *previous
	next.Revision, next.Disks = 1, append([]protocol.VMDisk(nil), previous.Disks...)
	next.Disks[0].StorageID = "repo-1"
	if err := clusterVMLocalUpdate(s, previous.ID, "update-reserve", "first-local-shared", previous, &next, nil); err != nil {
		t.Fatalf("master-local first shared update did not seed exact inventory: %v", err)
	}
	state, err := loadClusterVMs(s)
	if err != nil || state.VMs[previous.ID].PendingUpdate == nil || !clusterVMRecordMatchesSpec(state.VMs[previous.ID], *previous) {
		t.Fatalf("local seed state = %#v %v", state.VMs[previous.ID], err)
	}
}

func TestClusterVMUpdatePeerRejectsEmptyMasterAcknowledgement(t *testing.T) {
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
	var handler http.Handler = ClusterPeerHandler(master)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	server.TLS = config
	server.StartTLS()
	defer server.Close()
	ca, offer, err := CreateClusterJoinOffer(master, server.URL, member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(context.Background(), member, server.URL, ca, offer); err != nil {
		t.Fatal(err)
	}
	placementPeer(t, master, member)
	const vm = "11111111-1111-4111-8111-111111111111"
	previous := clusterVMTestSpec(vm, member.State.HostID)
	if err = clusterVMDefineRequestPeer(context.Background(), member, *previous, "create-ack-peer"); err != nil {
		t.Fatal(err)
	}
	handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})
	next := *previous
	next.Revision = 1
	if err = clusterVMUpdateRequestPeer(context.Background(), member, vm, "update-reserve", "update-empty-ack", previous, &next, nil); err == nil || !strings.Contains(err.Error(), "did not confirm") {
		t.Fatalf("empty master acknowledgement was accepted: %v", err)
	}
}

func TestClusterVMRecoveryPeerRefusesOldMasterWithoutSpecAck(t *testing.T) {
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
	joinHandler := ClusterPeerHandler(master)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, clusterVMPath) {
			if _, err := AuthenticateClusterPeer(master, r); err != nil {
				http.Error(w, "peer rejected", http.StatusUnauthorized)
				return
			}
			// Old peers returned a generic success and did not bind an optional VM.
			_ = json.NewEncoder(w).Encode(clusterVMRequest{VMID: "11111111-1111-4111-8111-111111111111", Action: "define"})
			return
		}
		joinHandler.ServeHTTP(w, r)
	}))
	server.TLS = config
	server.StartTLS()
	defer server.Close()
	ca, offer, err := CreateClusterJoinOffer(master, server.URL, member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(context.Background(), member, server.URL, ca, offer); err != nil {
		t.Fatal(err)
	}
	const vm = "11111111-1111-4111-8111-111111111111"
	if err = clusterVMRequestPeer(context.Background(), member, vm, "define", nil, false, clusterVMTestSpec(vm, member.State.HostID), nil); err == nil || !strings.Contains(err.Error(), "did not confirm") {
		t.Fatalf("old master acknowledgement accepted: %v", err)
	}
}

func TestClusterVMStartRejectsMalformedMasterAcknowledgement(t *testing.T) {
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
	const vmID = "11111111-1111-4111-8111-111111111111"
	var reply clusterVMRequest
	joinHandler := ClusterPeerHandler(master)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, clusterVMPath) {
			if _, err := AuthenticateClusterPeer(master, r); err != nil {
				http.Error(w, "peer rejected", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(reply)
			return
		}
		joinHandler.ServeHTTP(w, r)
	}))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	ca, offer, err := CreateClusterJoinOffer(master, server.URL, member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(context.Background(), member, server.URL, ca, offer); err != nil {
		t.Fatal(err)
	}

	valid := clusterVMRequest{VMID: vmID, Action: "start", OperationID: "start-remote", Permit: strings.Repeat("a", 64), Epoch: 4}
	for _, tc := range []struct {
		name  string
		reply clusterVMRequest
	}{
		{name: "empty 200", reply: clusterVMRequest{}},
		{name: "wrong VM", reply: clusterVMRequest{VMID: "22222222-2222-4222-8222-222222222222", Action: "start", Permit: valid.Permit, Epoch: valid.Epoch}},
		{name: "wrong action", reply: clusterVMRequest{VMID: vmID, Action: "wake", Permit: valid.Permit, Epoch: valid.Epoch}},
		{name: "missing permit", reply: clusterVMRequest{VMID: vmID, Action: "start", Epoch: valid.Epoch}},
		{name: "zero epoch", reply: clusterVMRequest{VMID: vmID, Action: "start", Permit: valid.Permit}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply = tc.reply
			permit, epoch := "", uint64(0)
			if err := clusterVMRequestPeerBound(context.Background(), member, vmID, "start", "start-remote", 0, &permit, false, nil, &epoch); err == nil {
				t.Fatalf("invalid start acknowledgement was accepted: %#v", tc.reply)
			}
		})
	}
	reply = valid
	permit, epoch := "", uint64(0)
	if err := clusterVMRequestPeerBound(context.Background(), member, vmID, "start", "start-remote", 0, &permit, false, nil, &epoch); err != nil || permit != valid.Permit || epoch != valid.Epoch {
		t.Fatalf("valid start acknowledgement = permit %q epoch %d err %v", permit, epoch, err)
	}
}

func TestClusterVMDeleteAdmissionAllowsRetainedSnapshots(t *testing.T) {
	for _, shared := range []bool{false, true} {
		for _, deleteDisks := range []bool{false, true} {
			name := "local"
			if shared {
				name = "shared"
			}
			t.Run(name+"/delete_disks="+strconv.FormatBool(deleteDisks), func(t *testing.T) {
				s := peerStore(t, "host-a", "cluster-1")
				maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
				local, sharedVM := autostartFixture(t, s, false, false)
				autostartVirsh(t, local.ID, sharedVM.ID)
				vm := local
				if shared {
					vm = sharedVM
					sharedVMFixtureIdentity(t, s)
				}
				if err := clusterVMLocal(s, vm.ID, "define", nil, true, &vm, nil); err != nil {
					t.Fatal(err)
				}
				state, err := loadClusterVMs(s)
				if err != nil {
					t.Fatal(err)
				}
				reservation, err := clusterVMRecoveryReservationFor(state.VMs[vm.ID], "retained-point", "snapshot-create", strings.Repeat("d", 64), 1)
				if err != nil {
					t.Fatal(err)
				}
				record := state.VMs[vm.ID]
				record.Snapshots = []protocol.ClusterVMSnapshot{snapshotDescriptorForTest(reservation, "before-change", "")}
				state.VMs[vm.ID] = record
				wantCatalog := slices.Clone(record.Snapshots)
				if err = saveClusterVMs(s, state); err != nil {
					t.Fatal(err)
				}
				command := protocol.Command{OperationID: "delete-retained", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{
					VMID: vm.ID, ClusterID: s.State.ClusterID, HostID: s.State.HostID, DeleteDisks: deleteDisks,
				}}
				if _, err := AdmitClusterVMExecution(context.Background(), s, command); err != nil {
					t.Fatalf("delete of a VM with a snapshot was refused: %v", err)
				}
				state, err = loadClusterVMs(s)
				if err != nil || !reflect.DeepEqual(state.VMs[vm.ID].Snapshots, wantCatalog) || state.VMs[vm.ID].PendingRecovery != nil {
					t.Fatalf("admission changed the owner record or catalog: %#v (%v)", state.VMs[vm.ID], err)
				}
				if got := state.Inventory[s.State.HostID].Deleted; slices.Contains(got, vm.ID) {
					t.Fatalf("admission published a tombstone: %v", got)
				}
			})
		}
	}
}

func TestClusterVMDeleteAdmissionRefusesPendingSnapshotRecovery(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
	local, shared := autostartFixture(t, s, false, false)
	autostartVirsh(t, local.ID, shared.ID)
	if err := clusterVMLocal(s, local.ID, "define", nil, true, &local, nil); err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs[local.ID]
	reservation, err := clusterVMRecoveryReservationFor(record, "pending-snapshot", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := snapshotDescriptorForTest(reservation, "before-change", "")
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(record.Spec)
	if err != nil {
		t.Fatal(err)
	}
	descriptor.Dependencies = &dependencies
	record.PendingRecovery, record.PendingSnapshot = &reservation, &descriptor
	state.VMs[local.ID] = record
	if err = saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{OperationID: "delete-pending", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{
		VMID: local.ID, ClusterID: s.State.ClusterID, HostID: s.State.HostID,
	}}
	if _, err = AdmitClusterVMExecution(context.Background(), s, command); err == nil {
		t.Fatal("delete was admitted while snapshot recovery remained pending")
	}
	state, err = loadClusterVMs(s)
	if err != nil || state.VMs[local.ID].PendingRecovery == nil || *state.VMs[local.ID].PendingRecovery != reservation {
		t.Fatalf("refused delete cleared pending recovery: %#v (%v)", state.VMs[local.ID], err)
	}
}

func TestClusterVMDeleteCheckRejectsMalformedAndMismatchedAcknowledgements(t *testing.T) {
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
	var reply clusterVMRequest
	joinHandler := ClusterPeerHandler(master)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, clusterVMPath) {
			joinHandler.ServeHTTP(w, r)
			return
		}
		if _, err := AuthenticateClusterPeer(master, r); err != nil {
			http.Error(w, "peer rejected", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(reply)
	}))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	ca, offer, err := CreateClusterJoinOffer(master, server.URL, member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(context.Background(), member, server.URL, ca, offer); err != nil {
		t.Fatal(err)
	}
	const vmID = "11111111-1111-4111-8111-111111111111"
	vm := clusterVMTestSpec(vmID, member.State.HostID)
	for _, invalid := range []clusterVMRequest{
		{},
		{VMID: vmID, Action: "define", SpecMatch: true},
		{VMID: vmID, Action: "delete-check"},
		{VMID: "22222222-2222-4222-8222-222222222222", Action: "delete-check", SpecMatch: true},
	} {
		reply = invalid
		if err := clusterVMRequestPeer(context.Background(), member, vmID, "delete-check", nil, false, vm, nil); err == nil {
			t.Fatalf("invalid delete acknowledgement accepted: %#v", invalid)
		}
	}
	reply = clusterVMRequest{VMID: vmID, Action: "delete-check", SpecMatch: true}
	if err := clusterVMRequestPeer(context.Background(), member, vmID, "delete-check", nil, false, vm, nil); err != nil {
		t.Fatalf("exact delete acknowledgement rejected: %v", err)
	}
}

func TestAuthenticatedClusterMasterDeleteCheckIgnoresSnapshotCount(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	const vmID = "11111111-1111-4111-8111-111111111111"
	spec := *clusterVMTestSpec(vmID, member.State.HostID)
	record := clusterVMRecord{ClusterID: master.State.ClusterID, VMID: vmID, HostID: member.State.HostID, State: "stopped", Epoch: 1, Spec: spec}
	reservation, err := clusterVMRecoveryReservationFor(record, "snapshot-point-1", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := snapshotDescriptorForTest(reservation, "before-change", "")
	record.Snapshots = []protocol.ClusterVMSnapshot{descriptor}
	save := func(r clusterVMRecord) {
		t.Helper()
		if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vmID: r}}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(count int) error {
		return clusterVMRequestPeerCounted(context.Background(), member, vmID, "delete-check", "", 0, count, nil, false, &spec, nil)
	}
	save(record)
	for _, count := range []int{0, 1, 2} {
		if err := check(count); err != nil {
			t.Fatalf("master refused delete sent with count %d of 1: %v", count, err)
		}
	}
	state, err := loadClusterVMs(master)
	if err != nil || !reflect.DeepEqual(state.VMs[vmID].Snapshots, record.Snapshots) {
		t.Fatalf("delete-check changed the retained catalog: %#v (%v)", state.VMs[vmID], err)
	}
	// Unresolved snapshot state still refuses.
	pendingRecovery := record
	pendingRecovery.Snapshots = nil
	pendingSnapshot := pendingRecovery
	pendingRecovery.PendingRecovery, pendingRecovery.PendingSnapshot = &reservation, &descriptor
	pendingSnapshot.PendingSnapshot = &descriptor
	for name, r := range map[string]clusterVMRecord{"pending-recovery": pendingRecovery, "pending-snapshot": pendingSnapshot} {
		save(r)
		if err := check(0); err == nil {
			t.Fatalf("master allowed delete with %s", name)
		}
	}
}

func TestClusterVMLocalDeleteCheckIgnoresSnapshotCount(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	maintenanceMembership(t, s, "master-1", maintenanceMember("master-1", false))
	const vmID = "11111111-1111-4111-8111-111111111111"
	spec := *clusterVMTestSpec(vmID, s.State.HostID)
	record := clusterVMRecord{ClusterID: s.State.ClusterID, VMID: vmID, HostID: s.State.HostID, State: "stopped", Epoch: 1, Spec: spec}
	reservation, err := clusterVMRecoveryReservationFor(record, "snapshot-point-1", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := snapshotDescriptorForTest(reservation, "before-change", "")
	record.Snapshots = []protocol.ClusterVMSnapshot{descriptor}
	save := func(r clusterVMRecord) {
		t.Helper()
		if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{vmID: r}}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(count int) error {
		return clusterVMRequestPeerCounted(context.Background(), s, vmID, "delete-check", "", 0, count, nil, false, &spec, nil)
	}
	save(record)
	for _, count := range []int{0, 1, 2} {
		if err := check(count); err != nil {
			t.Fatalf("owner-local delete sent with count %d of 1: %v", count, err)
		}
	}
	// Unresolved snapshot state still refuses.
	pendingRecovery := record
	pendingRecovery.Snapshots = nil
	pendingSnapshot := pendingRecovery
	pendingRecovery.PendingRecovery, pendingRecovery.PendingSnapshot = &reservation, &descriptor
	pendingSnapshot.PendingSnapshot = &descriptor
	for name, r := range map[string]clusterVMRecord{"pending-recovery": pendingRecovery, "pending-snapshot": pendingSnapshot} {
		save(r)
		if err := check(0); err == nil {
			t.Fatalf("owner-local delete allowed %s", name)
		}
	}
}

// A pending backup or restore run of the VM refuses a delete in both the master's own (local) and
// the authenticated peer delete-check, with no effect on the record.
func TestClusterVMDeleteCheckRefusesPendingBackupRun(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	run := func(status string) protocol.BackupRun {
		return protocol.BackupRun{OperationID: "backup-run-1", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", VMID: vmID,
			RepositoryID: "repo-1", Stage: "running", Status: status, CreatedAt: time.Now().UTC()}
	}
	for _, variant := range []string{"local", "peer"} {
		t.Run(variant, func(t *testing.T) {
			master, member := peerStore(t, "master-1", "cluster-1"), (*Store)(nil)
			owner := master
			if variant == "peer" {
				member = peerStore(t, "member-1", "other-cluster")
				joinPeerMember(t, master, member)
				owner = member
			} else {
				maintenanceMembership(t, master, "master-1", maintenanceMember("master-1", false))
			}
			spec := *clusterVMTestSpec(vmID, owner.State.HostID)
			record := clusterVMRecord{ClusterID: master.State.ClusterID, VMID: vmID, HostID: owner.State.HostID, State: "stopped", Epoch: 1, Spec: spec}
			save := func(r clusterVMRecord) {
				t.Helper()
				if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vmID: r}}); err != nil {
					t.Fatal(err)
				}
			}
			check := func() error {
				return clusterVMRequestPeerBound(context.Background(), owner, vmID, "delete-check", "", 0, nil, false, &spec, nil)
			}
			save(record)
			if err := check(); err != nil {
				t.Fatalf("delete-check of an idle VM: %v", err)
			}
			if err := saveClusterBackupRun(master, run("pending")); err != nil {
				t.Fatal(err)
			}
			if err := check(); err == nil || !strings.Contains(err.Error(), "backup or restore is in progress") {
				t.Fatalf("delete-check passed a pending backup run: %v", err)
			}
			if err := saveClusterBackupRun(master, run("succeeded")); err != nil {
				t.Fatal(err)
			}
			if err := check(); err != nil {
				t.Fatalf("delete-check refused after the run settled: %v", err)
			}
			state, err := loadClusterVMs(master)
			if err != nil || !reflect.DeepEqual(state.VMs[vmID], record) {
				t.Fatalf("delete-check changed the record: %#v (%v)", state.VMs[vmID], err)
			}
		})
	}
}

// A delete the master's record holds back names what holds it, in both the master's own (local)
// and the peer delete-check: a backup's unconfirmed snapshot once read as "this delete does not
// match the cluster master's record of the VM", which tells the operator nothing.
func TestClusterVMDeleteCheckNamesPendingWork(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	for _, variant := range []string{"local", "peer"} {
		t.Run(variant, func(t *testing.T) {
			master, owner := peerStore(t, "master-1", "cluster-1"), (*Store)(nil)
			owner = master
			if variant == "peer" {
				owner = peerStore(t, "member-1", "other-cluster")
				joinPeerMember(t, master, owner)
			} else {
				maintenanceMembership(t, master, "master-1", maintenanceMember("master-1", false))
			}
			spec := *clusterVMTestSpec(vmID, owner.State.HostID)
			record := clusterVMRecord{ClusterID: master.State.ClusterID, VMID: vmID, HostID: owner.State.HostID, State: "stopped", Epoch: 1, Spec: spec}
			for name, want := range map[string]string{
				"pending-snapshot": "an earlier snapshot task for this VM is unfinished",
				"pending-update":   "an earlier change to this VM has not finished yet",
				"pending-start":    "the VM is starting",
			} {
				pending := record
				switch name {
				case "pending-snapshot":
					// A backup's snapshot whose confirmation never came back holds both.
					reservation, err := clusterVMRecoveryReservationFor(record, "backup-run-1", "snapshot-create", strings.Repeat("d", 64), 1)
					if err != nil {
						t.Fatal(err)
					}
					descriptor := snapshotDescriptorForTest(reservation, "backup", "")
					pending.PendingRecovery, pending.PendingSnapshot = &reservation, &descriptor
				case "pending-update":
					pending.PendingUpdate = &clusterVMPendingUpdate{OperationID: "update-1"}
				case "pending-start":
					pending.PendingStartOperationID = "start-1"
				}
				if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vmID: pending}}); err != nil {
					t.Fatal(err)
				}
				err := clusterVMRequestPeerBound(context.Background(), owner, vmID, "delete-check", "", 0, nil, false, &spec, nil)
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("%s: delete-check refusal = %v, want %q", name, err, want)
				}
			}
		})
	}
}

// A start names an unfinished change as its reason only to the host that owns the VM, and only when
// that is the reason.
func TestStartNamesAnUnfinishedChange(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	const unfinished = "an earlier change to this VM has not finished yet"
	for _, variant := range []string{"local", "peer"} {
		t.Run(variant, func(t *testing.T) {
			master := peerStore(t, "master-1", "cluster-1")
			owner := master
			if variant == "peer" {
				owner = peerStore(t, "member-1", "other-cluster")
				joinPeerMember(t, master, owner)
			} else {
				maintenanceMembership(t, master, "master-1", maintenanceMember("master-1", false))
			}
			for name, tc := range map[string]struct {
				change func(*clusterVMRecord)
				named  bool
			}{
				"unfinished change": {func(r *clusterVMRecord) { r.PendingUpdate = &clusterVMPendingUpdate{OperationID: "update-1"} }, true},
				"another start":     {func(r *clusterVMRecord) { r.PendingStartOperationID = "start-0" }, false},
				"another owner": {func(r *clusterVMRecord) {
					r.HostID, r.PendingUpdate = "member-9", &clusterVMPendingUpdate{OperationID: "update-1"}
				}, false},
			} {
				record := clusterVMRecord{ClusterID: master.State.ClusterID, VMID: vmID, HostID: owner.State.HostID, State: "stopped", Epoch: 1, Spec: *clusterVMTestSpec(vmID, owner.State.HostID)}
				tc.change(&record)
				if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vmID: record}}); err != nil {
					t.Fatal(err)
				}
				var permit string
				err := clusterVMRequestPeerBound(context.Background(), owner, vmID, "start", "start-1", 0, &permit, false, nil, nil)
				if err == nil || strings.Contains(err.Error(), unfinished) != tc.named {
					t.Fatalf("%s: start refusal = %v", name, err)
				}
			}
		})
	}
}

// A change the master refuses says what holds the VM and names the task, on the master's own VMs and
// on a member's. One text for every reason once told the operator nothing.
func TestVMChangeRefusalNamesWhatHoldsTheVM(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	spec := *clusterVMTestSpec(vmID, "owner-1")
	next := spec
	next.Revision++
	stale := next
	stale.Revision++
	invalid := next
	invalid.Name = ""
	for name, tc := range map[string]struct {
		change func(*clusterVMRecord)
		next   protocol.VMCreateSpec
		want   string
	}{
		"earlier change": {func(r *clusterVMRecord) { r.PendingUpdate = &clusterVMPendingUpdate{OperationID: "update-1"} }, next, "has not finished yet (task update-1)"},
		"snapshot": {func(r *clusterVMRecord) {
			r.PendingRecovery = &protocol.ClusterVMRecoveryReservation{OperationID: "snapshot-1"}
		}, next, "snapshot task of this VM is not finished (task snapshot-1)"},
		"start":   {func(r *clusterVMRecord) { r.State, r.PendingStartOperationID = "starting", "start-1" }, next, "is starting (task start-1)"},
		"moved":   {func(r *clusterVMRecord) { r.HostID = "owner-2" }, next, "on another host (owner-2)"},
		"stale":   {func(*clusterVMRecord) {}, stale, "was changed after you opened it"},
		"invalid": {func(*clusterVMRecord) {}, invalid, protocol.ValidateVMSpec(invalid).Error()},
	} {
		t.Run(name, func(t *testing.T) {
			record := clusterVMRecord{ClusterID: spec.ClusterID, VMID: vmID, HostID: "owner-1", State: "stopped", Epoch: 1, Spec: spec}
			tc.change(&record)
			if err := reserveClusterVMUpdate(&record, "owner-1", "update-2", tc.next); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("refusal = %v, want %q", err, tc.want)
			}
		})
	}
}

// A change that failed on its host while the master still holds the VM keeps the host's own reason. It
// was once replaced by "Waiting for the cluster master to confirm it".
func TestHeldVMChangeKeepsTheHostsReason(t *testing.T) {
	const reason = "Secure Boot cannot be changed for this VM."
	s := peerStore(t, "host-a", "cluster-1")
	previous := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	attempted := *previous
	attempted.Revision++
	command := protocol.Command{OperationID: "update-failed", Kind: "vm-update", VM: &attempted}
	s.State.Journal[command.OperationID] = JournalEntry{Command: &command, Status: "needs_attention"}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	outcomes := []protocol.ManagedOutcome{{OperationID: command.OperationID, Kind: command.Kind, ID: attempted.ID, Status: "failed", Error: reason}}
	got := confirmClusterVMUpdateOutcomes(context.Background(), s, outcomes, []protocol.StorageRegistration{{ID: "repo-1", Kind: protocol.StorageKindNFS}})
	if got[0].Status != "needs_attention" || !strings.HasPrefix(got[0].Error, reason) || !strings.Contains(got[0].Error, "this host has no record that the change failed") {
		t.Fatalf("held change = %+v", got[0])
	}
}

func TestClusterVMInventoryTombstoneRefusesUnresolvedSnapshotStateButPrunesSettledCatalog(t *testing.T) {
	for _, kind := range []string{"settled-catalog", "pending-recovery", "pending-snapshot"} {
		t.Run(kind, func(t *testing.T) {
			s := peerStore(t, "host-a", "cluster-1")
			membership := maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
			const vmID = "11111111-1111-4111-8111-111111111111"
			spec := *clusterVMTestSpec(vmID, s.State.HostID)
			record := clusterVMRecord{ClusterID: s.State.ClusterID, VMID: vmID, HostID: s.State.HostID, State: "stopped", Epoch: 1, Spec: spec}
			reservation, err := clusterVMRecoveryReservationFor(record, "snapshot-point-1", "snapshot-create", strings.Repeat("d", 64), 1)
			if err != nil {
				t.Fatal(err)
			}
			descriptor := snapshotDescriptorForTest(reservation, "before-change", "")
			switch kind {
			case "pending-recovery":
				record.PendingRecovery, record.PendingSnapshot = &reservation, &descriptor
			case "pending-snapshot":
				record.PendingSnapshot = &descriptor
			default:
				record.Snapshots = []protocol.ClusterVMSnapshot{descriptor}
			}
			if err = saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{vmID: record}}); err != nil {
				t.Fatal(err)
			}
			inv := clusterVMInventory{HostID: s.State.HostID, Generation: membership.Generation, Deleted: []string{vmID}}
			err = recordClusterVMInventory(s, membership, inv)
			state, loadErr := loadClusterVMs(s)
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			got, ok := state.VMs[vmID]
			if kind == "settled-catalog" {
				if err != nil || ok {
					t.Fatalf("tombstone left the settled catalog behind: %#v (%v)", got, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "snapshot state") {
				t.Fatalf("unsafe owner tombstone was accepted: %v", err)
			}
			if !ok || !reflect.DeepEqual(got.PendingRecovery, record.PendingRecovery) || !reflect.DeepEqual(got.PendingSnapshot, record.PendingSnapshot) {
				t.Fatalf("rejected tombstone erased snapshot state: %#v", got)
			}
			if accepted := state.Inventory[s.State.HostID]; slices.Contains(accepted.Deleted, vmID) {
				t.Fatalf("rejected tombstone was persisted: %#v", accepted)
			}
		})
	}
}

func TestClusterVMDeleteCheckRefusesFrozenAuthorityWithoutBlockingEmergencyStop(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	if err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	peer.Transfer = &clusterTransferRecord{Frozen: true}
	err = saveClusterPeer(s, peer)
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := requireClusterVMAuthorityWritable(s, "delete-check", false); err == nil {
		t.Fatal("snapshot delete-check was allowed after authority freeze")
	}
	if err := requireClusterVMAuthorityWritable(s, "stop", false); err != nil {
		t.Fatalf("emergency stop was blocked by authority freeze: %v", err)
	}
}

func TestReserveClusterVMSnapshotRequiresExactAuthenticatedMasterAcknowledgement(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	for _, store := range []*Store{master, member} {
		if err := EnsureClusterMembership(store); err != nil {
			t.Fatal(err)
		}
	}
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	masterHandler := ClusterPeerHandler(master)
	var loseSettlementReply atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, clusterVMPath) && loseSettlementReply.CompareAndSwap(true, false) {
			recorded := httptest.NewRecorder()
			masterHandler.ServeHTTP(recorded, r)
			http.Error(w, "snapshot settlement acknowledgement was lost", http.StatusServiceUnavailable)
			return
		}
		masterHandler.ServeHTTP(w, r)
	}))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	ca, offer, err := CreateClusterJoinOffer(master, server.URL, member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(context.Background(), member, server.URL, ca, offer); err != nil {
		t.Fatal(err)
	}
	memberConfig, err := ClusterPeerTLSConfig(member)
	if err != nil {
		t.Fatal(err)
	}
	memberHandler := ClusterPeerHandler(member)
	var loseReplicaReply atomic.Bool
	memberServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == clusterReplicaPath && loseReplicaReply.CompareAndSwap(true, false) {
			recorded := httptest.NewRecorder()
			memberHandler.ServeHTTP(recorded, r)
			http.Error(w, "replica acknowledgement was lost", http.StatusServiceUnavailable)
			return
		}
		memberHandler.ServeHTTP(w, r)
	}))
	memberServer.TLS = memberConfig
	memberServer.StartTLS()
	t.Cleanup(memberServer.Close)
	setMemberPeerOrigin(t, master, member.State.HostID, memberServer.URL)
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", member.State.HostID)
	writeClusterVMSnapshotTestStorage(t, master)
	keepNoFileRecoveryRecords(t)
	record := clusterVMRecord{ClusterID: master.State.ClusterID, VMID: spec.ID, HostID: member.State.HostID, Epoch: 7, State: "stopped", Spec: spec}
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}}); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{OperationID: "snapshot_member_1", Kind: "snapshot-create", VM: &spec, Snapshot: &protocol.VMSnapshotRequest{Name: "before-upgrade"}}
	createdAt := time.Date(2026, 9, 25, 13, 0, 0, 0, time.UTC)
	loseReplicaReply.Store(true)
	if _, err := ReserveClusterVMSnapshot(context.Background(), member, command, 1, strings.Repeat("e", 64), createdAt, nil); err == nil {
		t.Fatal("snapshot reservation returned after the exact member commit acknowledgement was lost")
	}
	state, err := loadClusterVMs(master)
	if err != nil || state.VMs[spec.ID].PendingRecovery == nil || state.VMs[spec.ID].PendingRecovery.OperationID != command.OperationID {
		t.Fatalf("lost reservation ACK did not retain the exact durable master reservation: %#v (%v)", state.VMs[spec.ID], err)
	}
	reservation, err := ReserveClusterVMSnapshot(context.Background(), member, command, 1, strings.Repeat("e", 64), createdAt, nil)
	if err != nil {
		t.Fatal(err)
	}
	reservedReplica := storedReplica(t, member)
	var reservedVMs map[string]clusterVMRecord
	if reservedReplica == nil || json.Unmarshal(reservedReplica.Replica.VMs, &reservedVMs) != nil ||
		reservedVMs[spec.ID].PendingRecovery == nil || reservedVMs[spec.ID].PendingRecovery.OperationID != command.OperationID {
		t.Fatalf("snapshot reservation returned before its exact authority replica was stored by the owner: replica=%+v vmstate=%+v", reservedReplica, reservedVMs)
	}
	if reservation.OwnerHostID != member.State.HostID || reservation.ClusterID != master.State.ClusterID || reservation.IntentSHA256 != strings.Repeat("e", 64) {
		t.Fatalf("member received a mismatched master reservation: %#v", reservation)
	}
	state, err = loadClusterVMs(master)
	if err != nil || state.VMs[spec.ID].PendingRecovery == nil || *state.VMs[spec.ID].PendingRecovery != reservation {
		t.Fatalf("master did not persist member reservation: %#v (%v)", state.VMs[spec.ID], err)
	}
	record = state.VMs[spec.ID]
	descriptor := *record.PendingSnapshot
	evidence := protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("f", 64), Snapshot: &descriptor}
	masterPeer, err := loadClusterPeer(master)
	if err != nil {
		t.Fatal(err)
	}
	masterPeer.Transfer = &clusterTransferRecord{Frozen: true}
	if err := saveClusterPeer(master, masterPeer); err != nil {
		t.Fatal(err)
	}
	if err := clusterVMSnapshotSettlementPeer(context.Background(), member, evidence, nil, nil); err == nil {
		t.Fatal("snapshot settlement mutated a frozen cluster authority")
	}
	state, err = loadClusterVMs(master)
	if err != nil || state.VMs[spec.ID].PendingRecovery == nil {
		t.Fatalf("frozen settlement did not retain its pending reservation: %#v (%v)", state.VMs[spec.ID], err)
	}
	masterPeer.Transfer = nil
	if err := saveClusterPeer(master, masterPeer); err != nil {
		t.Fatal(err)
	}
	changed := evidence
	changedDescriptor := descriptor
	changedDescriptor.Name = "different-name"
	changed.Snapshot = &changedDescriptor
	if err := clusterVMSnapshotSettlementPeer(context.Background(), member, changed, nil, nil); err == nil {
		t.Fatal("master accepted terminal evidence for a different snapshot descriptor")
	}
	loseSettlementReply.Store(true)
	if err := clusterVMSnapshotSettlementPeer(context.Background(), member, evidence, nil, nil); err == nil {
		t.Fatal("owner observed a settlement success after the HTTP acknowledgement was lost")
	}
	settledReplica := storedReplica(t, member)
	var settledVMs map[string]clusterVMRecord
	if settledReplica == nil || json.Unmarshal(settledReplica.Replica.VMs, &settledVMs) != nil ||
		settledVMs[spec.ID].LastSettledRecovery == nil || !reflect.DeepEqual(*settledVMs[spec.ID].LastSettledRecovery, evidence) {
		t.Fatal("lost settlement response preceded exact replica acknowledgement")
	}
	if err := clusterVMSnapshotSettlementPeer(context.Background(), member, evidence, nil, nil); err != nil {
		t.Fatalf("master did not acknowledge the exact terminal evidence: %v", err)
	}
	if err := clusterVMSnapshotSettlementPeer(context.Background(), member, evidence, nil, nil); err != nil {
		t.Fatalf("exact settlement replay after a lost acknowledgement was not idempotent: %v", err)
	}
	settledReplica = storedReplica(t, member)
	settledVMs = nil
	if settledReplica == nil || json.Unmarshal(settledReplica.Replica.VMs, &settledVMs) != nil ||
		settledVMs[spec.ID].LastSettledRecovery == nil || !reflect.DeepEqual(*settledVMs[spec.ID].LastSettledRecovery, evidence) {
		t.Fatal("snapshot settlement returned before its exact terminal receipt was stored by the owner")
	}
	state, err = loadClusterVMs(master)
	if err != nil || state.VMs[spec.ID].LastSettledRecovery == nil || !reflect.DeepEqual(*state.VMs[spec.ID].LastSettledRecovery, evidence) {
		t.Fatalf("master did not durably store the exact settlement: %#v (%v)", state.VMs[spec.ID], err)
	}
	listed, err := ListClusterVMSnapshots(context.Background(), member, spec.ID)
	if err != nil || len(listed) != 1 || !reflect.DeepEqual(listed[0], descriptor) {
		t.Fatalf("member list did not read the master catalog: %#v (%v)", listed, err)
	}
}

func TestSnapshotReservationAcknowledgementBindsOwnerOrderAndDenial(t *testing.T) {
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	request := clusterVMRequest{
		VMID: spec.ID, Action: "snapshot-reserve", OperationID: "snapshot_ack_1", VM: &spec,
		Snapshot:          &protocol.VMSnapshotRequest{Name: "before-upgrade"},
		SnapshotCreatedAt: time.Date(2026, 9, 25, 13, 0, 0, 0, time.UTC),
		IntentSHA256:      strings.Repeat("a", 64), OwnerOperationOrder: 9,
	}
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: spec.ID, HostID: "host-a", Epoch: 4, Spec: spec}
	accepted, err := clusterVMRecoveryReservationFor(record, request.OperationID, "snapshot-create", request.IntentSHA256, request.OwnerOperationOrder)
	if err != nil {
		t.Fatal(err)
	}
	ack := snapshotReservationAck(request, accepted)
	if !validClusterVMSnapshotReservationAck(ack, request, "cluster-1", "host-a") {
		t.Fatal("exact accepted reservation acknowledgement was rejected")
	}

	changed := ack
	changedReservation := *ack.SnapshotReservation
	changedReservation.OwnerOperationOrder++
	changed.SnapshotReservation = &changedReservation
	if validClusterVMSnapshotReservationAck(changed, request, "cluster-1", "host-a") {
		t.Fatal("acknowledgement with a different owner journal order was accepted")
	}

	denied := accepted
	denied.AdmissionRefusal = "name-in-use"
	denialAck := snapshotReservationAck(request, denied)
	if !validClusterVMSnapshotReservationAck(denialAck, request, "cluster-1", "host-a") {
		t.Fatal("exact definitive denial acknowledgement was rejected")
	}
	denialAck.SnapshotAccepted = true
	if validClusterVMSnapshotReservationAck(denialAck, request, "cluster-1", "host-a") {
		t.Fatal("denial acknowledgement also authorized snapshot creation")
	}
	denied.AdmissionRefusal = "storage-unavailable"
	denialAck = snapshotReservationAck(request, denied)
	if validClusterVMSnapshotReservationAck(denialAck, request, "cluster-1", "host-a") {
		t.Fatal("unsupported refusal code was accepted")
	}

	zeroOrder := request
	zeroOrder.OwnerOperationOrder = 0
	if validClusterVMSnapshotReservationAck(ack, zeroOrder, "cluster-1", "host-a") {
		t.Fatal("snapshot acknowledgement without an owner order was accepted")
	}
}

func TestSingleHostClusterVMLocalFenceUsesDurableOwnerAndPermit(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	const vm = "11111111-1111-4111-8111-111111111111"
	if err := clusterVMLocal(s, vm, "define", nil, true, clusterVMTestSpec(vm, "host-a"), nil); err != nil {
		t.Fatal(err)
	}
	permit := ""
	if err := clusterVMRequestPeerBound(context.Background(), s, vm, "start", "single-host-start", 0, &permit, false, nil, nil); err != nil || len(permit) != 64 {
		t.Fatalf("single-host start permit = %q, %v", permit, err)
	}
	if err := vmhost.WriteClusterVMStartPermit(s.dir, vm, permit); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(clusterVMFile(s)); err != nil {
		t.Fatalf("durable owner missing: %v", err)
	}
	if err := os.WriteFile(clusterStatePath(s), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := clusterVMRequestPeer(context.Background(), s, vm, "stopped", nil, false, nil, nil); err == nil {
		t.Fatal("corrupt peer state bypassed execution fence")
	}
}

func TestSharedVMCreateRejectsUnmountedNativeStoragePreflight(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-a", Name: "shared", Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports", Directory: "guests"}}, Generation: 1}
	journal := map[string]any{"command": protocol.Command{OperationID: "register-1", Kind: "storage-register", Storage: &storage}, "result": protocol.Result{OperationID: "register-1", Status: "succeeded"}, "applied_storage": storage}
	b, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "register-1.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	managed, checks := vmhost.NewManaged(dir).Applied(context.Background())
	if !managedVMChecksReady(checks) || len(managed.Storage) != 1 {
		t.Fatalf("real managed observations are not ready: storage=%#v checks=%#v", managed.Storage, checks)
	}
	if _, err = AdmitClusterVMExecution(context.Background(), s, protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: vm}); err == nil || !strings.Contains(err.Error(), "storage") {
		t.Fatalf("unmounted shared storage passed native placement preflight: %v", err)
	}
}

// A stop for the exact local owner of a cluster-shared guest never waits on the master or a
// storage lease: with no reachable cluster authority it still runs, writes no start permit and
// leaves durable ownership alone, while every action that can resume the guest stays refused.
func TestSharedVMStopOnlyBypassesUnavailableMasterWithoutPermitOrOwnerChange(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-a", Name: "shared", Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports", Directory: "guests"}}, Generation: 1}
	applied := storage
	applied.Identity.NFS = &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/exports", FilesystemID: "fs-test"}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	register, err := json.Marshal(map[string]any{"command": protocol.Command{OperationID: "register-1", Kind: "storage-register", Storage: &storage}, "result": protocol.Result{OperationID: "register-1", Status: "succeeded"}, "applied_storage": applied})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "register-1.json"), register, 0600); err != nil {
		t.Fatal(err)
	}
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	vm.Disks[0].StorageID = storage.ID
	virshDir := t.TempDir()
	virsh := filepath.Join(virshDir, "virsh")
	if err := os.WriteFile(virsh, []byte("#!/bin/sh\nprintf '%s\\n' '"+vm.ID+"'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", virshDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	b, err := json.Marshal(map[string]any{"command": protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: vm}, "result": protocol.Result{OperationID: "create-1", Status: "succeeded"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "create-1.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocal(s, vm.ID, "define", nil, true, vm, nil); err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocalBound(s, vm.ID, "start", "start-before-update", 0, nil, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocalBound(s, vm.ID, "running", "start-before-update", 2, nil, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	before, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}

	stop := protocol.Command{OperationID: "stop-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: "cluster-1", HostID: "host-a", Action: "force-stop"}}
	for _, action := range []string{"shutdown", "force-stop"} {
		command := stop
		command.OperationID = action + "-1"
		command.Power = &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: "cluster-1", HostID: "host-a", Action: action}
		finish, err := AdmitClusterVMExecution(context.Background(), s, command)
		if err != nil {
			t.Fatalf("unreachable-master %s admission: %v", action, err)
		}
		if err := finish(protocol.Result{OperationID: command.OperationID, Status: "succeeded"}, nil); err != nil {
			t.Fatalf("unreachable-master %s completion: %v", action, err)
		}
		if _, err := clusterVMCommandExecutionContext(context.Background(), s, command); err != nil {
			t.Fatalf("unreachable-master %s context: %v", action, err)
		}
	}
	if _, err := os.Stat(filepath.Join(s.dir, "cluster-vm-start-permits", vm.ID+".json")); !os.IsNotExist(err) {
		t.Fatalf("stop-only admission wrote a start permit: %v", err)
	}
	after, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("stop-only admission changed durable cluster ownership: before=%#v after=%#v", before, after)
	}

	for _, action := range []string{"start", "reboot", "force-reboot"} {
		command := stop
		command.OperationID = action + "-1"
		command.Power = &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: "cluster-1", HostID: "host-a", Action: action}
		if _, err := AdmitClusterVMExecution(context.Background(), s, command); err == nil {
			t.Fatalf("%s bypassed the unavailable cluster master", action)
		}
	}
	for _, mismatch := range []protocol.VMPowerRequest{
		{VMID: vm.ID, ClusterID: "other-cluster", HostID: "host-a", Action: "force-stop"},
		{VMID: vm.ID, ClusterID: "cluster-1", HostID: "host-b", Action: "force-stop"},
		{VMID: "22222222-1111-4111-8111-111111111111", ClusterID: "cluster-1", HostID: "host-a", Action: "force-stop"},
	} {
		command := stop
		command.OperationID = "mismatch-" + mismatch.VMID[:8]
		command.Power = &mismatch
		if err := clusterVMStopOnly(s, command, *vm); err == nil {
			t.Fatalf("mismatched stop received the exception: %#v", mismatch)
		}
	}
}

// sharedMediaVMStore is a single-host cluster master owning one VM on cluster-shared storage whose
// definition names an ISO.  Applied verifies durable VM definitions against libvirt, so a
// minimal private virsh stand-in keeps these admission-path tests from weakening the
// production fail-closed observation requirement.
func sharedMediaVMStore(t *testing.T) (*Store, *protocol.VMCreateSpec) {
	t.Helper()
	s := peerStore(t, "host-a", "cluster-1")
	if err := saveClusterPeer(s, clusterPeerState{Membership: protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-a", Generation: 1, Members: []protocol.ClusterMember{{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}}); err != nil {
		t.Fatal(err)
	}
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-a", Name: "shared", Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports", Directory: "guests"}}, Generation: 1}
	appliedStorage := storage
	appliedStorage.Identity.NFS = &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/exports", FilesystemID: "fs-test"}
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	// Install-media-first, the shape the create wizard produces when an ISO is chosen: the CD
	// drive boots before the disk, so an eject that renumbered it would need a stop.
	vm.MediaID, vm.Boot.MediaBootOrder, vm.Disks[0].BootOrder = "media-1", 1, 2
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	virshDir := t.TempDir()
	virsh := filepath.Join(virshDir, "virsh")
	if err := os.WriteFile(virsh, []byte("#!/bin/sh\ncase \"$*\" in\n  *domstate*) printf '%s\\n' 'shut off' ;;\n  *) printf '%s\\n' '"+vm.ID+"' ;;\nesac\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", virshDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for name, journal := range map[string]any{
		"register-1.json": map[string]any{"command": protocol.Command{OperationID: "register-1", Kind: "storage-register", Storage: &storage}, "result": protocol.Result{OperationID: "register-1", Status: "succeeded"}, "applied_storage": appliedStorage},
		"create-1.json":   map[string]any{"command": protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: vm}, "result": protocol.Result{OperationID: "create-1", Status: "succeeded"}},
	} {
		b, err := json.Marshal(journal)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := clusterVMLocal(s, vm.ID, "define", nil, true, vm, nil); err != nil {
		t.Fatal(err)
	}
	return s, vm
}

func sharedMediaCommand(vm *protocol.VMCreateSpec, op, action, media string) protocol.Command {
	return protocol.Command{OperationID: op, Kind: "vm-media", VMMedia: &protocol.VMMediaRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: action, MediaID: media}}
}

// A media command carries its VM identity in VMMedia rather than Command.VM.
// It must therefore take the same shared-storage ownership path before the
// managed engine can change a guest's persisted media definition.  A change to
// the durable definition needs the master's prior→next transition, so a raw
// vm-media command that would rewrite it stays fail-closed here.
func TestSharedVMMediaUsesOwnerAdmissionBeforeExecution(t *testing.T) {
	s, vm := sharedMediaVMStore(t)
	next := *vm
	next.Revision = 1
	if err := clusterVMLocalUpdate(s, vm.ID, "update-reserve", "update-1", vm, &next, nil); err != nil {
		t.Fatal(err)
	}
	command := sharedMediaCommand(vm, "media-1", "eject", "")
	if _, shared, err := clusterSharedVM(context.Background(), s, command); err != nil || !shared {
		t.Fatalf("media did not resolve the managed shared VM: shared=%v err=%v", shared, err)
	}
	if _, err := AdmitClusterVMExecution(context.Background(), s, command); err == nil {
		t.Fatalf("shared media bypassed pending owner admission: %v", err)
	}
}

// A console eject or library insert on a shared VM is applied as the same durable
// prior→next definition transition vm-update uses, so the master reserves the exact next
// revision and its committed Spec cannot drift from the host's definition.
func TestSharedVMMediaChangeBecomesDurableDefinitionUpdate(t *testing.T) {
	s, vm := sharedMediaVMStore(t)
	command := sharedMediaCommand(vm, "media-1", "eject", "")
	update := ClusterVMMediaCommand(context.Background(), s, command)
	if update.Kind != "vm-update" || update.OperationID != command.OperationID || update.VM == nil {
		t.Fatalf("media change was not expressed as a definition transition: %+v", update)
	}
	if update.VM.Revision != vm.Revision+1 || update.VM.MediaID != "" || update.VM.Boot.MediaBootOrder != vm.Boot.MediaBootOrder || update.VM.ID != vm.ID {
		t.Fatalf("unexpected next definition: %+v", update.VM)
	}
	// The transition must stay applicable to a running guest: ejecting a disc is not a reason
	// to stop a VM, and Core's update path refuses any change NeedsStop reports.
	if stops, err := protocol.NeedsStop(*vm, *update.VM); err != nil || len(stops) != 0 {
		t.Fatalf("eject of a running shared VM classified stop-first: %v %v", stops, err)
	}
	// This fixture intentionally has no mountable NFS export. Model the exact
	// interrupted update replay so native placement does not retry a side effect;
	// the master must retain the matching durable reservation.
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs[vm.ID]
	if err = reserveClusterVMUpdate(&record, s.State.HostID, command.OperationID, *update.VM); err != nil {
		t.Fatal(err)
	}
	state.VMs[vm.ID] = record
	if err = saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{"command": update, "result": protocol.Result{OperationID: update.OperationID, Status: "needs_attention"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, update.OperationID+".json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	finish, err := AdmitClusterVMExecution(context.Background(), s, update)
	if err != nil || finish == nil {
		t.Fatalf("durable media transition refused: %v", err)
	}
	state, err = loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record = state.VMs[vm.ID]
	if record.PendingUpdate == nil || record.PendingUpdate.OperationID != command.OperationID || !reflect.DeepEqual(record.PendingUpdate.Next, *update.VM) {
		t.Fatalf("master did not reserve the media revision: %+v", record.PendingUpdate)
	}
	if record.Spec.MediaID != "media-1" {
		t.Fatalf("committed Spec changed before the host proved the update: %+v", record.Spec)
	}
}

// Re-inserting the ISO the definition already names changes no durable state: it reconnects a
// tray after a guest ejected the disc, so it keeps the vm-media path and needs only
// the owner admission every other execution action takes.
func TestSharedVMMediaReinsertKeepsDefinitionAndIsAdmitted(t *testing.T) {
	s, vm := sharedMediaVMStore(t)
	command := sharedMediaCommand(vm, "media-2", "insert", "media-1")
	if same := ClusterVMMediaCommand(context.Background(), s, command); !reflect.DeepEqual(same, command) {
		t.Fatalf("a reconnect of the recorded ISO must not become a definition update: %+v", same)
	}
	finish, err := AdmitClusterVMExecution(context.Background(), s, command)
	if err != nil || finish == nil {
		t.Fatalf("reconnecting the recorded ISO was refused: %v", err)
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	if record := state.VMs[vm.ID]; record.PendingUpdate != nil || record.Spec.MediaID != "media-1" {
		t.Fatalf("tray reconnect changed the durable owner record: %+v", record)
	}
}

// Execute compares a redelivered command byte for byte against the journal, so the transition
// must be reused exactly, not derived again from a definition the first attempt already
// changed.  Otherwise one operation ID would mean two different commands.
func TestSharedVMMediaRedeliveryReusesJournaledCommand(t *testing.T) {
	s, vm := sharedMediaVMStore(t)
	command := sharedMediaCommand(vm, "media-1", "eject", "")
	update := ClusterVMMediaCommand(context.Background(), s, command)
	if update.VM == nil {
		t.Fatalf("media change was not expressed as a definition transition: %+v", update)
	}
	applied := *update.VM
	b, err := json.Marshal(map[string]any{"command": update, "result": protocol.Result{OperationID: update.OperationID, Status: "succeeded"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "media-1.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	again := ClusterVMMediaCommand(context.Background(), s, command)
	if again.Kind != "vm-update" || again.VM == nil || !reflect.DeepEqual(*again.VM, applied) {
		t.Fatalf("redelivered media operation was not reused as journaled: %+v", again.VM)
	}
	changed := sharedMediaCommand(vm, "media-1", "insert", "media-1")
	if got := ClusterVMMediaCommand(context.Background(), s, changed); !reflect.DeepEqual(got, changed) {
		t.Fatalf("changed media payload reused a different journaled transition: %+v", got)
	}
}

// A needs_attention update after native define must block only that VM.
// Other shared-storage operations depend on cluster inventory publication.
func TestSharedVMUnresolvedUpdateDoesNotBlockClusterInventory(t *testing.T) {
	ctx := context.Background()
	s, vm := sharedMediaVMStore(t)
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	writeJournal := func(op string, next *protocol.VMCreateSpec, status, stage string) {
		t.Helper()
		b, err := json.Marshal(map[string]any{"command": protocol.Command{OperationID: op, Kind: "vm-update", VM: next}, "result": protocol.Result{OperationID: op, Status: status}, "stage": stage})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, op+".json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	rev1 := *vm
	rev1.Revision, rev1.MediaID = 1, ""
	if err := clusterVMLocalUpdate(s, vm.ID, "update-reserve", "update-1", vm, &rev1, nil); err != nil {
		t.Fatal(err)
	}
	writeJournal("update-1", &rev1, "succeeded", "defined")
	evidence, err := vmhost.NewManaged(dir).SuccessfulVMUpdateEvidence(ctx, vm.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = clusterVMLocalUpdate(s, vm.ID, "update-commit", "update-1", nil, nil, &evidence); err != nil {
		t.Fatal(err)
	}
	rev2 := rev1
	rev2.Revision, rev2.MediaID = 2, "media-1"
	if err = clusterVMLocalUpdate(s, vm.ID, "update-reserve", "update-2", &rev1, &rev2, nil); err != nil {
		t.Fatal(err)
	}
	writeJournal("update-2", &rev2, "needs_attention", "defining")
	if err = PublishClusterVMInventory(ctx, s); err != nil {
		t.Fatalf("an unresolved update of one shared VM blocked cluster inventory: %v", err)
	}
	start := protocol.Command{OperationID: "start-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "start"}}
	if _, err = AdmitClusterVMExecution(ctx, s, start); err == nil {
		t.Fatal("VM with an unresolved update was admitted to start")
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	if record := state.VMs[vm.ID]; record.PendingUpdate == nil || record.PendingUpdate.OperationID != "update-2" || !reflect.DeepEqual(record.Spec, rev1) {
		t.Fatalf("inventory changed the unresolved owner record: %+v", record)
	}
}

func TestSingleHostClusterMasterPublishesSharedVMInventory(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if PublishClusterVMInventory(context.Background(), s) == nil {
		t.Fatal("a Core without a membership record published cluster VM inventory")
	}
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	if err := PublishClusterVMInventory(context.Background(), s); err != nil {
		t.Fatalf("single-host cluster master refused shared VM power: %v", err)
	}
}

// A console media change on a shared VM is journaled by the agent as vm-media while
// the managed engine executes it as a vm-update under the same operation ID. Once Core settles
// that update from native observation, the report path must confirm it with the master exactly
// as it does for a vm-update entry instead of pinning it at needs_attention.
func TestSharedVMRewrittenMediaOutcomeConfirmsWithClusterOwner(t *testing.T) {
	sharedStorage := []protocol.StorageRegistration{{ID: "repo-1", Kind: protocol.StorageKindNFS}}
	setup := func(t *testing.T, managed protocol.Command, status, stage string, unapplied bool) (*Store, *protocol.VMCreateSpec, protocol.Command) {
		t.Helper()
		s, vm := sharedMediaVMStore(t)
		media := sharedMediaCommand(vm, "media-op", "eject", "")
		next := *vm
		next.Revision, next.MediaID = 1, ""
		if err := clusterVMLocalUpdate(s, vm.ID, "update-reserve", media.OperationID, vm, &next, nil); err != nil {
			t.Fatal(err)
		}
		if managed.VM == nil && managed.Kind == "vm-update" {
			managed.VM = &next
		}
		b, err := json.Marshal(map[string]any{"command": managed, "result": protocol.Result{OperationID: media.OperationID, Status: status}, "stage": stage, "unapplied_observed": unapplied})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, media.OperationID+".json"), b, 0600); err != nil {
			t.Fatal(err)
		}
		s.State.Journal[media.OperationID] = JournalEntry{Command: &media, Status: "needs_attention"}
		return s, vm, media
	}
	t.Run("applied", func(t *testing.T) {
		s, vm, media := setup(t, protocol.Command{OperationID: "media-op", Kind: "vm-update"}, "succeeded", "defined", false)
		evidence, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).SuccessfulVMUpdateEvidence(context.Background(), vm.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err = clusterVMLocalUpdate(s, vm.ID, "update-commit", media.OperationID, nil, nil, &evidence); err != nil {
			t.Fatal(err)
		}
		got := confirmClusterVMUpdateOutcomes(context.Background(), s, []protocol.ManagedOutcome{{OperationID: media.OperationID, Kind: "vm-update", ID: vm.ID, Status: "succeeded"}}, sharedStorage)
		if got[0].Status != "succeeded" || s.State.Journal[media.OperationID].Status != "succeeded" {
			t.Fatalf("settled media update was not confirmed with the cluster owner: %+v %#v", got, s.State.Journal[media.OperationID])
		}
		if got[0].Kind != "vm-media" {
			t.Fatalf("settled media outcome must keep the requested kind the Controller tracks: %+v", got)
		}
		if entry := s.State.Journal[media.OperationID]; entry.Command.Kind != "vm-media" {
			t.Fatalf("confirmation rewrote the agent journal command: %+v", entry.Command)
		}
	})
	t.Run("unapplied", func(t *testing.T) {
		s, vm, media := setup(t, protocol.Command{OperationID: "media-op", Kind: "vm-update"}, "failed", "defining", true)
		got := confirmClusterVMUpdateOutcomes(context.Background(), s, []protocol.ManagedOutcome{{OperationID: media.OperationID, Kind: "vm-update", ID: vm.ID, Status: "failed"}}, sharedStorage)
		if got[0].Status != "failed" || s.State.Journal[media.OperationID].Status != "failed" {
			t.Fatalf("proven-unapplied media update was not aborted at the cluster owner: %+v %#v", got, s.State.Journal[media.OperationID])
		}
		if got[0].Kind != "vm-media" {
			t.Fatalf("aborted media outcome must keep the requested kind the Controller tracks: %+v", got)
		}
		state, err := loadClusterVMs(s)
		if err != nil || state.VMs[vm.ID].PendingUpdate != nil || !clusterVMRecordMatchesSpec(state.VMs[vm.ID], *vm) {
			t.Fatalf("abort left the owner record pending or changed: %+v %v", state.VMs[vm.ID], err)
		}
	})
	t.Run("mismatched managed command fails closed", func(t *testing.T) {
		other := *clusterVMTestSpec("22222222-1111-4111-8111-111111111111", "host-a")
		other.Revision = 1
		for name, managed := range map[string]protocol.Command{
			"vm-media":   {OperationID: "media-op", Kind: "vm-media", VMMedia: &protocol.VMMediaRequest{VMID: "11111111-1111-4111-8111-111111111111", Action: "eject"}},
			"foreign VM": {OperationID: "media-op", Kind: "vm-update", VM: &other},
		} {
			s, vm, media := setup(t, managed, "succeeded", "defined", false)
			got := confirmClusterVMUpdateOutcomes(context.Background(), s, []protocol.ManagedOutcome{{OperationID: media.OperationID, Kind: "vm-update", ID: vm.ID, Status: "succeeded"}}, sharedStorage)
			if got[0].Status != "needs_attention" || s.State.Journal[media.OperationID].Status != "needs_attention" {
				t.Fatalf("%s: unmatched managed command was confirmed: %+v", name, got)
			}
			if got[0].Kind != "vm-media" {
				t.Fatalf("%s: unmatched media outcome must stay on the Controller's vm-media task: %+v", name, got)
			}
		}
	})
}

func mustLoadClusterVMs(t *testing.T, s *Store) clusterVMState {
	t.Helper()
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// Inventory must treat pmsuspended as running so a sleeping guest doesn't block host operations.
// Start wakes it without a permit, epoch change or change to the master's running state.
func TestSharedVMAsleepIsAdmittedAsWake(t *testing.T) {
	ctx := context.Background()
	s, vm := sharedMediaVMStore(t)
	virsh := filepath.Join(strings.SplitN(os.Getenv("PATH"), string(os.PathListSeparator), 2)[0], "virsh")
	if err := os.WriteFile(virsh, []byte("#!/bin/sh\ncase \"$*\" in\n  *domstate*) printf '%s\\n' \"$NEX_TEST_STATE\" ;;\n  *) printf '%s\\n' '"+vm.ID+"' ;;\nesac\n"), 0700); err != nil {
		t.Fatal(err)
	}
	permit, epoch := "", uint64(0)
	if err := clusterVMLocalBound(s, vm.ID, "start", "wake-setup", 0, &permit, false, nil, &epoch); err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocalBound(s, vm.ID, "running", "wake-setup", epoch, nil, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEX_TEST_STATE", "pmsuspended")
	if err := PublishClusterVMInventory(ctx, s); err != nil {
		t.Fatalf("a sleeping guest blocked cluster inventory: %v", err)
	}
	start := protocol.Command{OperationID: "wake-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "start"}}
	finish, err := AdmitClusterVMExecution(ctx, s, start)
	if err != nil || finish == nil {
		t.Fatalf("start of a sleeping guest was refused: %v", err)
	}
	if record := mustLoadClusterVMs(t, s).VMs[vm.ID]; record.State != "running" || record.Epoch != epoch {
		t.Fatalf("wake changed the durable owner record: %+v", record)
	}
	if entries, _ := os.ReadDir(filepath.Join(s.dir, "cluster/vm-permits")); len(entries) != 0 {
		t.Fatal("wake wrote a start permit, which would admit a second execution")
	}
	if err := finish(protocol.Result{OperationID: "wake-1", Status: "succeeded"}, nil); err != nil {
		t.Fatal(err)
	}
	if record := mustLoadClusterVMs(t, s).VMs[vm.ID]; record.State != "running" || record.Epoch != epoch {
		t.Fatalf("wake completion changed the durable owner record: %+v", record)
	}
}

// A local VM's start writes no master record, so this is a shared VM's admission.
func TestFailedStartPreflightReleasesExactClusterAdmission(t *testing.T) {
	ctx := context.Background()
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	_, local := autostartFixture(t, s, false, false)
	sharedVMFixtureIdentity(t, s)
	autostartVirsh(t, "11111111-1111-4111-8111-111111111111", local.ID)
	previousLease := joinClusterVMStorageLease
	t.Cleanup(func() { joinClusterVMStorageLease = previousLease })
	joinClusterVMStorageLease = func(ctx context.Context, _ *Store, _ protocol.VMCreateSpec, _ []protocol.StorageRegistration, _ bool) (context.Context, error) {
		return ctx, nil
	}
	if err := clusterVMLocal(s, local.ID, "define", nil, true, &local, nil); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{OperationID: "start-memory-preflight", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: local.ID, ClusterID: local.ClusterID, HostID: local.HostID, Action: "start"}}
	if applied, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(ctx); !managedVMChecksReady(checks) {
		t.Fatalf("fixture managed state unavailable: %#v %#v", applied, checks)
	}
	finish, err := AdmitClusterVMExecution(ctx, s, command)
	if err != nil || finish == nil {
		t.Fatalf("start admission failed: %v", err)
	}
	if record := mustLoadClusterVMs(t, s).VMs[local.ID]; record.State != "starting" {
		t.Fatalf("start admission state = %+v", record)
	}
	if err := finish(protocol.Result{OperationID: command.OperationID, Status: "failed", Error: "insufficient available memory"}, nil); err != nil {
		t.Fatal(err)
	}
	if record := mustLoadClusterVMs(t, s).VMs[local.ID]; record.State != "stopped" || record.PendingStartOperationID != "" {
		t.Fatalf("definite preflight failure left a shutoff VM reserved as starting: %+v", record)
	}
}

func TestAutomaticCreateStartCompletionRequiresDefinitiveFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		start     string
		outcome   string
		observed  string
		wantState string
		pending   bool
	}{
		{name: "preflight failure", start: "insufficient available memory to start this VM including 2 GiB host reserve", outcome: "failed-before-request", observed: "shut off", wantState: "stopped"},
		{name: "libvirt refused", start: "libvirt refused the start request: virsh failed: exit status 1: error: Hook script execution failed", outcome: "refused", observed: "shut off", wantState: "stopped"},
		{name: "request outcome uncertain", start: "libvirt did not confirm the start request; inspect the VM on its host", outcome: "uncertain", observed: "shut off", wantState: "starting", pending: true},
		{name: "interrupted start", start: "interrupted before the automatic start completed", outcome: "uncertain", observed: "shut off", wantState: "starting", pending: true},
		{name: "reason without outcome", start: "libvirt refused the start request; inspect the VM on its host", observed: "shut off", wantState: "starting", pending: true},
		{name: "uncertain but currently running", start: "libvirt did not confirm the start request; inspect the VM on its host", outcome: "uncertain", observed: "running", wantState: "running"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := peerStore(t, "host-a", "cluster-1")
			if err := EnsureClusterMembership(s); err != nil {
				t.Fatal(err)
			}
			// A local VM's start writes no master record, so this is a shared VM's admission.
			other, local := autostartFixture(t, s, false, false)
			sharedVMFixtureIdentity(t, s)
			keepNoFileRecoveryRecords(t)
			local.StartAfterCreate = true
			t.Setenv("NEX_TEST_STATE", tc.observed)
			autostartVirsh(t, other.ID, local.ID)
			previousLease := joinClusterVMStorageLease
			t.Cleanup(func() { joinClusterVMStorageLease = previousLease })
			joinClusterVMStorageLease = func(ctx context.Context, _ *Store, _ protocol.VMCreateSpec, _ []protocol.StorageRegistration, _ bool) (context.Context, error) {
				return ctx, nil
			}
			command := protocol.Command{OperationID: "create-" + local.ID, Kind: "vm-create", VM: &local}
			journalPath := filepath.Join(s.dir, vmhost.JournalDir, command.OperationID+".json")
			journal, err := json.Marshal(map[string]any{
				"command":       command,
				"result":        protocol.Result{OperationID: command.OperationID, Status: "succeeded"},
				"stage":         "started",
				"start":         "started",
				"start_outcome": "started",
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(journalPath, journal, 0600); err != nil {
				t.Fatal(err)
			}
			if err := clusterVMLocal(s, local.ID, "define", nil, true, &local, nil); err != nil {
				t.Fatal(err)
			}
			finish, err := AdmitClusterVMExecution(context.Background(), s, command)
			if err != nil || finish == nil {
				t.Fatalf("automatic create-start admission: %v", err)
			}
			journal, err = json.Marshal(map[string]any{
				"command":       command,
				"result":        protocol.Result{OperationID: command.OperationID, Status: "succeeded"},
				"stage":         "started",
				"start":         tc.start,
				"start_outcome": tc.outcome,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(journalPath, journal, 0600); err != nil {
				t.Fatal(err)
			}
			if err := finish(protocol.Result{OperationID: command.OperationID, Status: "succeeded"}, nil); err != nil {
				t.Fatalf("automatic create-start completion: %v", err)
			}
			record := mustLoadClusterVMs(t, s).VMs[local.ID]
			if record.State != tc.wantState || (record.PendingStartOperationID != "") != tc.pending {
				t.Fatalf("automatic start completion = %+v, want state %s pending=%v", record, tc.wantState, tc.pending)
			}
		})
	}
}

func TestClusterVMStartTransitionRequiresExactCurrentOperationAndEpoch(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	const vmID = "11111111-1111-4111-8111-111111111111"
	if err := clusterVMLocal(s, vmID, "define", nil, true, clusterVMTestSpec(vmID, "host-a"), nil); err != nil {
		t.Fatal(err)
	}
	permit, epoch := "", uint64(0)
	if err := clusterVMLocalBound(s, vmID, "start", "start-current", 0, &permit, false, nil, &epoch); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		op    string
		epoch uint64
	}{
		{name: "stale operation", op: "start-old", epoch: epoch},
		{name: "stale epoch", op: "start-current", epoch: epoch - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := clusterVMLocalBound(s, vmID, "stopped", tc.op, tc.epoch, nil, false, nil, nil); err == nil {
				t.Fatal("stale start outcome cleared the current admission")
			}
			pending := mustLoadClusterVMs(t, s).VMs[vmID]
			if pending.State != "starting" || pending.PendingStartOperationID != "start-current" || pending.Epoch != epoch {
				t.Fatalf("stale outcome changed current start: %+v", pending)
			}
		})
	}
	if err := clusterVMLocalBound(s, vmID, "running", "start-current", epoch, nil, false, nil, nil); err != nil {
		t.Fatalf("exact successful start transition: %v", err)
	}
	settled := mustLoadClusterVMs(t, s).VMs[vmID]
	if settled.State != "running" || settled.PendingStartOperationID != "" || settled.Epoch != epoch {
		t.Fatalf("exact start completion did not clear the pending binding: %+v", settled)
	}
}

// Remote create reconciliation and local vm-update confirmation use define with Create=false
// to check an existing owner record. The check writes nothing, so it needs no placement
// or start guard and can run during an authority freeze.
func TestDefineWithoutCreateOnlyChecksTheOwnerRecord(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	const vm = "11111111-1111-4111-8111-111111111111"
	spec := clusterVMTestSpec(vm, "host-a")
	if err := clusterVMLocal(s, vm, "define", nil, false, spec, nil); err == nil {
		t.Fatal("define without create seeded an owner record that did not exist")
	}
	if _, err := os.Stat(clusterVMFile(s)); err == nil {
		t.Fatal("a refused owner check wrote the durable record")
	}
	if err := clusterVMLocal(s, vm, "define", nil, true, spec, nil); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(clusterVMFile(s))
	if err != nil {
		t.Fatal(err)
	}
	if err = clusterVMLocal(s, vm, "define", nil, false, spec, nil); err != nil {
		t.Fatalf("matching owner check refused: %v", err)
	}
	after, err := os.ReadFile(clusterVMFile(s))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("an owner check rewrote the durable record:\n%s\n%s", before, after)
	}
	// It grants nothing, so a drained host does not refuse it either.
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", true))
	if err = clusterVMLocal(s, vm, "define", nil, false, spec, nil); err != nil {
		t.Fatalf("a drained host refused an owner check: %v", err)
	}
}

// Tags ride in the definition the master commits, so a replacement Controller re-adopts them.
func TestClusterVMUpdateCommitKeepsTagsInMasterRecord(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	const vm = "11111111-1111-4111-8111-111111111112"
	previous := clusterVMTestSpec(vm, "host-a")
	if err := clusterVMLocal(s, vm, "define", nil, true, previous, nil); err != nil {
		t.Fatal(err)
	}
	next := *previous
	next.Revision, next.Tags = 1, []string{"prod", "web"}
	if err := clusterVMLocalUpdate(s, vm, "update-reserve", "update-tags", previous, &next, nil); err != nil {
		t.Fatal(err)
	}
	evidence := vmhost.VMUpdateEvidence{OperationID: "update-tags", Status: "succeeded", Previous: *previous, Current: next}
	if err := clusterVMLocalUpdate(s, vm, "update-commit", "update-tags", nil, nil, &evidence); err != nil {
		t.Fatal(err)
	}
	if got := mustLoadClusterVMs(t, s).VMs[vm].Spec.Tags; !slices.Equal(got, next.Tags) {
		t.Fatalf("master record tags = %v", got)
	}
}

func TestUnacknowledgedMasterReservationStaysRetryable(t *testing.T) {
	saved := &http.Response{StatusCode: http.StatusConflict, Header: http.Header{clusterSnapshotSavedHeader: {"1"}}, Body: io.NopCloser(strings.NewReader("the manifest volume could not be written"))}
	err := snapshotReservationRefusal(saved, "refused")
	if !errors.Is(err, vmhost.ErrSnapshotReservationUnconfirmed) {
		t.Fatalf("saved-but-unacknowledged reservation must stay retryable: %v", err)
	}
	if unwrapped := errors.Unwrap(err); unwrapped == nil || !strings.Contains(unwrapped.Error(), "the manifest volume could not be written") {
		t.Fatalf("the master's reason was dropped from the chain: %v", unwrapped)
	}
	lost := &http.Response{StatusCode: http.StatusBadGateway, Body: io.NopCloser(strings.NewReader("reply lost"))}
	if err := snapshotReservationRefusal(lost, "refused"); !errors.Is(err, vmhost.ErrSnapshotReservationUnconfirmed) {
		t.Fatalf("a server error may follow a saved reservation and must stay retryable: %v", err)
	}
	// Message text carries no meaning: only the marker the master sets does.
	refused := &http.Response{StatusCode: http.StatusConflict, Body: io.NopCloser(strings.NewReader("snapshot state was saved but is not yet acknowledged by every ready member"))}
	if err := snapshotReservationRefusal(refused, "refused"); errors.Is(err, vmhost.ErrSnapshotReservationUnconfirmed) {
		t.Fatalf("a plain refusal must not be retryable: %v", err)
	}
}

// A delete or release request is admitted only for the VM the request names, this host and its
// cluster: clusterSharedVM prefers a command's VM definition, so a command carrying both a VM and a
// different delete target must not be admitted against the wrong VM.
func TestClusterVMDeleteMatchesOwnerChecksVMIdentity(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	const vmID, otherID = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	v := clusterVMTestSpec(vmID, s.State.HostID)
	del := func(id, cluster, host string) protocol.Command {
		return protocol.Command{Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: id, ClusterID: cluster, HostID: host}}
	}
	release := func(id, cluster, host string) protocol.Command {
		return protocol.Command{Kind: "vm-release-retained", ReleaseRetained: &protocol.VMReleaseRetainedRequest{VMID: id, ClusterID: cluster, HostID: host, Confirmation: "x"}}
	}
	for name, build := range map[string]func(id, cluster, host string) protocol.Command{"delete": del, "release": release} {
		if !clusterVMDeleteMatchesOwner(s, build(vmID, s.State.ClusterID, s.State.HostID), *v) {
			t.Fatalf("%s: the owner's own request was refused", name)
		}
		for label, cmd := range map[string]protocol.Command{
			"another VM":      build(otherID, s.State.ClusterID, s.State.HostID),
			"another cluster": build(vmID, "cluster-2", s.State.HostID),
			"another host":    build(vmID, s.State.ClusterID, "host-b"),
		} {
			if clusterVMDeleteMatchesOwner(s, cmd, *v) {
				t.Fatalf("%s for %s was admitted", name, label)
			}
		}
	}
	if clusterVMDeleteMatchesOwner(s, protocol.Command{Kind: "vm-delete"}, *v) {
		t.Fatal("a delete without its request was admitted")
	}
}

func TestClusterVMRestoreTPMRollbackEvidenceReleasesTheExactUpdateReservation(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	record := l.record()
	previous := record.Spec
	attempted := previous
	attempted.Name, attempted.Revision = "restored guest", previous.Revision+1
	if err := reserveClusterVMUpdate(&record, "master-1", "restore-replace-1", attempted); err != nil {
		t.Fatal(err)
	}
	writeClusterVMRecord(t, l.master, record)
	dir := filepath.Join(l.master.dir, vmhost.JournalDir)
	for _, journal := range []struct {
		id, status, stage string
		spec              protocol.VMCreateSpec
		unapplied         bool
	}{
		{"original-create", "succeeded", "defined", previous, false},
		{"restore-replace-1", "failed", "tpm-rolled-back", attempted, true},
	} {
		kind := "vm-create"
		if journal.unapplied {
			kind = "vm-update"
		}
		data, err := json.Marshal(map[string]any{
			"command": protocol.Command{OperationID: journal.id, Kind: kind, VM: &journal.spec},
			"result":  protocol.Result{OperationID: journal.id, Status: journal.status},
			"stage":   journal.stage, "unapplied_observed": journal.unapplied,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := vmhost.AtomicWrite(filepath.Join(dir, journal.id+".json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	evidence, err := vmhost.NewManaged(dir).FailedVMUpdateEvidence(context.Background(), labVMA, "restore-replace-1", attempted)
	if err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocalUpdate(l.master, labVMA, "update-abort", "restore-replace-1", nil, nil, &evidence); err != nil {
		t.Fatalf("journal-proven TPM rollback did not settle its update reservation: %v", err)
	}
	settled := l.record()
	if settled.PendingUpdate != nil || settled.LastAbortedUpdate == nil || !reflect.DeepEqual(settled.Spec, previous) || settled.State != "stopped" {
		t.Fatalf("rollback settlement lost the original stopped owner: %+v", settled)
	}
	if err := clusterVMLocalUpdate(l.master, labVMA, "update-abort", "restore-replace-1", nil, nil, &evidence); err != nil {
		t.Fatalf("lost abort reply was not replay-safe: %v", err)
	}
}

// labLocalSpec registers host-local storage on s and returns a VM whose only disk is on it.
func labLocalSpec(t *testing.T, s *Store, id string) protocol.VMCreateSpec {
	t.Helper()
	repo := protocol.StorageRegistration{ID: "local-1", ClusterID: "cluster-1", HostID: s.State.HostID, Name: "local", Path: t.TempDir(), Kind: protocol.StorageKindLocal, Generation: 1}
	writeAppliedClusterStorage(t, s, repo)
	spec := labSpec(id, s.State.HostID)
	spec.Name, spec.Disks[0].StorageID = "Local guest "+id[:4], repo.ID
	return spec
}

// writeLabLocalVM journals spec as created on s, with the disk layout an edit's native preflight reads.
func writeLabLocalVM(t *testing.T, s *Store, spec protocol.VMCreateSpec) {
	t.Helper()
	storage, _ := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	i := slices.IndexFunc(storage, func(r protocol.StorageRegistration) bool { return r.ID == spec.Disks[0].StorageID })
	if i < 0 {
		t.Fatal("local storage is not registered")
	}
	op := "vm-" + spec.ID
	journal, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: op, Kind: "vm-create", VM: &spec},
		"result":  protocol.Result{OperationID: op, Status: "succeeded"},
		"disks":   []string{filepath.Join(storage[i].Path, "nex/vms", spec.ID, "disk-0.qcow2")}, "targets": []string{"vda"},
	})
	if err == nil {
		err = os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, op+".json"), journal, 0600)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// requireNativeOnly checks that local admission reaches native preflight without a
// master or authority record. Preflight itself can fail on test hosts without KVM.
func requireNativeOnly(t *testing.T, s *Store, cmd protocol.Command, err error) {
	t.Helper()
	membership, membershipErr := Membership(s)
	if membershipErr != nil {
		t.Fatal(membershipErr)
	}
	_, native := localClusterVMPlacement(context.Background(), s, membership.Generation, cmd.OperationID, cmd)
	if fmt.Sprint(err) != fmt.Sprint(native) {
		t.Fatalf("%s admission = %v, want only the host's native preflight (%v)", cmd.Kind, err, native)
	}
}

func labPower(s *Store, vmID, action string) protocol.Command {
	return protocol.Command{OperationID: "op-" + action + "-" + vmID, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vmID, ClusterID: "cluster-1", HostID: s.State.HostID, Action: action}}
}

// With its master powered off, a member still autostarts, starts, reboots, edits, creates and
// deletes its local VMs; a shared VM no disk lock covers (NFS with no storage lease) still needs
// the master. The member's replica fences a local VM that is being moved, restored or owned
// elsewhere.
func TestMemberRunsItsLocalVMsWithoutItsMaster(t *testing.T) {
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	const labVMC = "33333333-3333-4333-8333-333333333333"
	autostartVirsh(t, labVMA, labVMB)
	ctx := context.Background()
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	local := labLocalSpec(t, member, labVMA)
	sharedRepo := labSharedStorage(t)
	sharedRepo.HostID = "member-1"
	writeAppliedClusterStorage(t, member, sharedRepo)
	shared := labSpec(labVMB, "member-1")
	local.Autostart, shared.Autostart = true, true
	writeLabLocalVM(t, member, local)
	writeAppliedClusterVMSpec(t, member, shared)
	for _, spec := range []protocol.VMCreateSpec{local, shared} {
		writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: spec.ID, HostID: "member-1", State: "stopped", Epoch: 1, Spec: spec})
	}
	pushReplicas(t, master)
	lab.powerOff("master-1")

	// The member reboots while its master is down: its local guest comes back, the shared one
	// (NFS with no storage lease) waits.
	setClusterVMAutostartBootID(t, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	previous := executeClusterVMAutostart
	t.Cleanup(func() { executeClusterVMAutostart = previous })
	started := []string{}
	executeClusterVMAutostart = func(_ context.Context, _ *vmhost.ManagedEngine, command protocol.Command) (protocol.Result, error) {
		started = append(started, command.Power.VMID)
		return protocol.Result{OperationID: command.OperationID, Status: "succeeded"}, nil
	}
	ReconcileClusterVMAutostart(ctx, member)
	if !slices.Equal(started, []string{labVMA}) {
		t.Fatalf("autostart with the master powered off started %v, want only the local guest", started)
	}

	for _, action := range []string{"start", "reboot", "force-reboot", "wake"} {
		if _, err := AdmitClusterVMExecution(ctx, member, labPower(member, labVMA, action)); err != nil {
			t.Fatalf("local %s with the master powered off: %v", action, err)
		}
	}
	if _, err := AdmitClusterVMExecution(ctx, member, labPower(member, labVMB, "start")); err == nil {
		t.Fatal("a shared VM started without its master")
	}
	next := local
	next.Revision, next.Memory.SizeMiB, next.Autostart = local.Revision+1, 1024, true
	update := protocol.Command{OperationID: "op-update", Kind: "vm-update", VM: &next}
	_, err := AdmitClusterVMExecution(ctx, member, update)
	requireNativeOnly(t, member, update, err)
	created := labLocalSpec(t, member, labVMC)
	created.StartAfterCreate = true
	create := protocol.Command{OperationID: "op-create", Kind: "vm-create", VM: &created}
	_, err = AdmitClusterVMExecution(ctx, member, create)
	requireNativeOnly(t, member, create, err)
	deletion := protocol.Command{OperationID: "op-delete", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: labVMA, ClusterID: "cluster-1", HostID: "member-1"}}
	if _, err := AdmitClusterVMExecution(ctx, member, deletion); err != nil {
		t.Fatalf("local delete with the master powered off: %v", err)
	}
	// None of it wrote the master's record: that settles from the member's inventory.
	lab.powerOn("master-1")
	if record := clusterVMRecords(t, master)[labVMA]; record.State != "stopped" || !reflect.DeepEqual(record.Spec, local) {
		t.Fatalf("a local admission wrote the master's record: %+v", record)
	}

	for name, fence := range map[string]func(*clusterVMRecord){
		"move": func(r *clusterVMRecord) {
			r.PendingMigration = &clusterVMPendingMigration{OperationID: "op-move", SourceHostID: "member-1", TargetHostID: "master-1", Stage: clusterVMMigratePrepare}
		},
		"restore":       func(r *clusterVMRecord) { r.PendingUpdate = &clusterVMPendingUpdate{OperationID: "restore-replace-1"} },
		"another owner": func(r *clusterVMRecord) { r.HostID = "master-1" },
	} {
		record := clusterVMRecord{ClusterID: "cluster-1", VMID: labVMA, HostID: "member-1", State: "stopped", Epoch: 1, Spec: local}
		fence(&record)
		writeClusterVMRecord(t, master, record)
		pushReplicas(t, master)
		lab.powerOff("master-1")
		if _, err := AdmitClusterVMExecution(ctx, member, labPower(member, labVMA, "start")); err == nil {
			t.Fatalf("a local VM started from its replica during a %s", name)
		}
		if _, err := AdmitClusterVMExecution(ctx, member, labPower(member, labVMA, "force-stop")); err != nil {
			t.Fatalf("a %s blocked a stop: %v", name, err)
		}
		lab.powerOn("master-1")
	}
}

// A superseded host, and a master whose authority is frozen for a master change, start and
// edit their own local VMs; neither starts a shared one.
func TestRestrictedOrFrozenMasterStartsItsLocalVMs(t *testing.T) {
	for _, restriction := range []string{"superseded", "frozen"} {
		t.Run(restriction, func(t *testing.T) {
			t.Cleanup(vmhost.ManagedStorageReadyForTests())
			autostartVirsh(t, labVMA, labVMB)
			ctx := context.Background()
			lab := promotionLab(t, 1)
			master := lab.host("master-1")
			local := labLocalSpec(t, master, labVMA)
			writeAppliedClusterStorage(t, master, labSharedStorage(t))
			shared := labSpec(labVMB, "master-1")
			writeLabLocalVM(t, master, local)
			writeAppliedClusterVMSpec(t, master, shared)
			for _, spec := range []protocol.VMCreateSpec{local, shared} {
				writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: spec.ID, HostID: "master-1", State: "stopped", Epoch: 1, Spec: spec})
			}
			if restriction == "superseded" {
				markClusterAuthoritySuperseded(master)
			} else {
				freezeLabAuthority(t, lab, "op-freeze")
			}
			if _, err := AdmitClusterVMExecution(ctx, master, labPower(master, labVMA, "start")); err != nil {
				t.Fatalf("a %s master refused its local VM: %v", restriction, err)
			}
			next := local
			next.Revision, next.Memory.SizeMiB = local.Revision+1, 1024
			update := protocol.Command{OperationID: "op-update", Kind: "vm-update", VM: &next}
			_, err := AdmitClusterVMExecution(ctx, master, update)
			requireNativeOnly(t, master, update, err)
			if _, err := AdmitClusterVMExecution(ctx, master, labPower(master, labVMB, "start")); err == nil || !strings.Contains(err.Error(), map[string]string{"superseded": "another host became the cluster master", "frozen": "frozen"}[restriction]) {
				t.Fatalf("a %s master's shared start = %v", restriction, err)
			}
		})
	}
}

const labVMC, labVMD = "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"

// diskLockLab is a master and a member that owns four stopped shared VMs: labVMA on repo-1, an
// NFS repository in the cluster's storage lease, labVMB on shared LVM, labVMC on repo-2, an NFS
// repository outside the lease, and labVMD on SMB. lease is the master's storage lease (nil for
// none); the member holds the replica of it. The sanlock lockspace join is recorded, not run.
func diskLockLab(t *testing.T, lease *protocol.ClusterStorageLeaseConfig) (lab *transferLab, master, member *Store, joined *[]string) {
	t.Helper()
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	autostartVirsh(t, labVMA, labVMB, labVMC, labVMD)
	lab = promotionLab(t, 1)
	master, member = lab.host("master-1"), lab.host("member-1")
	nfs, outside := labSharedStorage(t), labSharedStorage(t)
	outside.ID, outside.Identity.NFS = "repo-2", &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/exports", FilesystemID: "nfs-fs-2"}
	lvm := protocol.StorageRegistration{ID: "lvm-1", ClusterID: "cluster-1", Name: "SAN", Kind: protocol.StorageKindISCSI, Generation: 1,
		Path: "/dev/nex_0123456789abcdef0123456789abcdef",
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-10.test:shared", LUN: 1,
			WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: "nex_0123456789abcdef0123456789abcdef"}},
		Identity: protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: "iqn.2026-10.test:shared", LUN: 1, WWID: "3600508b400105e210000900000490000", VolumeGroupUUID: "Xy3abc-1234"}}}
	smb := protocol.StorageRegistration{ID: "smb-1", ClusterID: "cluster-1", Name: "Share", Kind: protocol.StorageKindSMB, Generation: 1, Path: t.TempDir(),
		Source:   protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: "nas.example.test", Share: "vms"}},
		Identity: protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{Server: "nas.example.test", Share: "vms", FilesystemID: "smb-fs-1", MarkerID: "marker-1"}}}
	for id, repo := range map[string]protocol.StorageRegistration{labVMA: nfs, labVMB: lvm, labVMC: outside, labVMD: smb} {
		repo.HostID = "member-1"
		writeAppliedClusterStorage(t, member, repo)
		spec := labSpec(id, "member-1")
		spec.Disks[0].StorageID = repo.ID
		writeAppliedClusterVMSpec(t, member, spec)
		writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: id, HostID: "member-1", State: "stopped", Epoch: 1, Spec: spec})
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	for i := range state.Membership.Members {
		state.Membership.Members[i].Watchdog = &protocol.ClusterHostWatchdog{Kind: protocol.ClusterWatchdogSoftware, Device: "watchdog0", TimeoutSeconds: 60}
	}
	if err == nil {
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	setLabStorageLease(t, master, lease)
	setAgentSeam(t, &prepareClusterStorageLeaseForPush, func(context.Context, *Store) error { return nil })
	setAgentSeam(t, &checkSanlockWatchdogRunning, func(context.Context, protocol.ClusterHostWatchdog) (int, error) { return 1, nil })
	setAgentSeam(t, &checkSanlockWatchdogReady, func(_ context.Context, w protocol.ClusterHostWatchdog) (vmhost.SanlockWatchdogStatus, error) {
		return vmhost.SanlockWatchdogStatus{Device: w.Device, Kind: w.Kind, OwnerPID: 1, DeviceOpen: true}, nil
	})
	setAgentSeam(t, &validateClusterLeaseStorageAccess, func(_ context.Context, r protocol.StorageRegistration) (protocol.StorageRegistration, error) {
		return r, nil
	})
	setAgentSeam(t, &ensureClusterLeaseLockspace, func(_ context.Context, config vmhost.SanlockLockspaceConfig) (uint64, string, uint64, error) {
		return config.LocalHostID, "HOST_LIVE", 1, nil
	})
	setAgentSeam(t, &holdClusterStorageAuthorityLease, func(context.Context, *Store) error { return nil })
	pushReplicas(t, master)
	joined = &[]string{}
	setAgentSeam(t, &joinClusterVMStorageLease, func(ctx context.Context, _ *Store, vm protocol.VMCreateSpec, _ []protocol.StorageRegistration, _ bool) (context.Context, error) {
		*joined = append(*joined, vm.ID)
		return ctx, nil
	})
	return lab, master, member, joined
}

// registerMemberStorageOnMaster gives the master the member's repositories as its own
// registrations, so it accepts the member's inventory of VMs on them.
func registerMemberStorageOnMaster(t *testing.T, master, member *Store) {
	t.Helper()
	storage, _ := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir)).AppliedStorage()
	for _, registration := range storage {
		registration.HostID = "master-1"
		writeAppliedClusterStorage(t, master, registration)
	}
}

// fakeLVM puts lvs and lvchange on PATH: lvs lists vmID's disk volume, and lvchange records its
// arguments and refuses as lvmlockd does while another host holds the volume. It returns the
// recorded lvchange calls.
func fakeLVM(t *testing.T, vmID string) func() string {
	t.Helper()
	dir := t.TempDir()
	activations := filepath.Join(dir, "lvchange.log")
	for name, body := range map[string]string{
		"lvs":      "echo '  nex-" + vmID + "-disk0|'",
		"lvchange": "echo \"$*\" >> " + activations + "\necho '  LV locked by other host' >&2\nexit 5",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func() string {
		b, _ := os.ReadFile(activations)
		return string(b)
	}
}

// moveInReplica records, in the member's stored replica only, a move of vmID to the master.
func moveInReplica(t *testing.T, member *Store, vmID string) {
	t.Helper()
	replica, err := loadClusterReplica(member)
	var records map[string]clusterVMRecord
	if err == nil {
		err = json.Unmarshal(replica.Replica.VMs, &records)
	}
	if err == nil {
		record := records[vmID]
		record.PendingMigration = &clusterVMPendingMigration{OperationID: "op-move", SourceHostID: "member-1", TargetHostID: "master-1", Stage: clusterVMMigratePrepare}
		records[vmID] = record
		replica.Replica.VMs, err = json.Marshal(records)
	}
	if err == nil {
		err = saveClusterReplica(member, *replica)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// A start admitted without the master is checked again under the managed operations lock: once
// a move's record reaches the owner, the start is refused before any effect. A master-admitted
// start keeps the master's admission and takes no such recheck.
func TestStartWithoutTheMasterIsRefusedOnceAMoveHoldsTheVM(t *testing.T) {
	ctx := context.Background()
	lab, master, member, _ := diskLockLab(t, nil)
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	activations := fakeLVM(t, labVMB)
	start := labPower(member, labVMB, "start")
	run := func(ctx context.Context) protocol.Result {
		t.Helper()
		executionCtx, err := clusterVMCommandExecutionContext(ctx, member, start)
		if err != nil {
			t.Fatal(err)
		}
		result, err := engine.Execute(executionCtx, start, nil)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}

	lab.powerOff("master-1")
	admitted := withMasterlessAdmission(ctx)
	finish, err := AdmitClusterVMExecution(admitted, member, start)
	if err != nil {
		t.Fatalf("admission without the master: %v", err)
	}
	moveInReplica(t, member, labVMB)
	if result := run(admitted); result.Status != "failed" || !strings.Contains(result.Error, "is being moved") || activations() != "" {
		t.Fatalf("start after the move's record arrived = %+v, lvchange %q", result, activations())
	}
	if err := finish(protocol.Result{Status: "failed"}, nil); err != nil {
		t.Fatal(err)
	}

	// Control: the master admits the start, and the same lagging copy does not refuse it; it reaches
	// the disk lock (here refusing).
	lab.powerOn("master-1")
	registerMemberStorageOnMaster(t, master, member)
	pushReplicas(t, master)
	start.OperationID = "op-start-master"
	if _, err := AdmitClusterVMExecution(ctx, member, start); err != nil {
		t.Fatalf("master admission: %v", err)
	}
	moveInReplica(t, member, labVMB)
	if result := run(withMasterlessAdmission(ctx)); !strings.Contains(result.Error, "another host may be running it") {
		t.Fatalf("master-admitted start = %+v", result)
	}

	// An autostart admitted without the master is rechecked the same way.
	lab, master, member, _ = diskLockLab(t, nil)
	spec := clusterVMRecords(t, master)[labVMB].Spec
	spec.Autostart = true
	writeAppliedClusterVMSpec(t, member, spec)
	lab.powerOff("master-1")
	setClusterVMAutostartBootID(t, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	var autostarted protocol.Result
	setAgentSeam(t, &executeClusterVMAutostart, func(ctx context.Context, engine *vmhost.ManagedEngine, command protocol.Command) (protocol.Result, error) {
		moveInReplica(t, member, command.Power.VMID)
		autostarted, err = engine.Execute(ctx, command, nil)
		return autostarted, err
	})
	ReconcileClusterVMAutostart(ctx, member)
	if autostarted.Status != "failed" || !strings.Contains(autostarted.Error, "is being moved") {
		t.Fatalf("autostart after the move's record arrived = %+v", autostarted)
	}
}

// Without its master, the owner reboots and force-reboots a running shared VM a disk lock covers,
// in the same lease execution context as a start and with no new permit; the rest wait.
func TestOwnerRebootsADiskLockedSharedVMWithoutItsMaster(t *testing.T) {
	ctx := context.Background()
	lab, _, member, joined := diskLockLab(t, labStorageLease("cluster-1", "repo-1"))
	t.Setenv("NEX_TEST_STATE", "running")
	lab.powerOff("master-1")
	for _, action := range []string{"reboot", "force-reboot"} {
		for _, id := range []string{labVMA, labVMB} {
			*joined = nil
			command := labPower(member, id, action)
			finish, err := AdmitClusterVMExecution(ctx, member, command)
			if err != nil || startPermit(t, member, id) != nil {
				t.Fatalf("%s of %s without the master: %v, permit %v", action, id, err, startPermit(t, member, id))
			}
			if _, err := clusterVMCommandExecutionContext(ctx, member, command); err != nil || !slices.Equal(*joined, []string{id, id}) {
				t.Fatalf("%s of %s: execution context %v, lease joins %v", action, id, err, *joined)
			}
			if err := finish(protocol.Result{Status: "succeeded"}, nil); err != nil {
				t.Fatal(err)
			}
		}
		for _, id := range []string{labVMC, labVMD} {
			if _, err := AdmitClusterVMExecution(ctx, member, labPower(member, id, action)); err == nil || !strings.Contains(err.Error(), "no disk lock covers") {
				t.Fatalf("%s of uncovered %s without the master = %v", action, id, err)
			}
		}
	}
	media := protocol.Command{OperationID: "op-media", Kind: "vm-media", VMMedia: &protocol.VMMediaRequest{VMID: labVMB, ClusterID: "cluster-1", HostID: "member-1", Action: "eject"}}
	if _, err := AdmitClusterVMExecution(ctx, member, media); err == nil {
		t.Fatal("a shared VM's media changed without the master")
	}
	// A start of a guest already running here is admitted but takes no permit, which a later
	// start could otherwise use.
	finish, err := AdmitClusterVMExecution(ctx, member, labPower(member, labVMB, "start"))
	if err != nil || startPermit(t, member, labVMB) != nil {
		t.Fatalf("start of a running guest without the master: %v, permit %v", err, startPermit(t, member, labVMB))
	}
	if err := finish(protocol.Result{Status: "succeeded"}, nil); err != nil || startPermit(t, member, labVMB) != nil {
		t.Fatalf("after the start of a running guest: %v, permit %v", err, startPermit(t, member, labVMB))
	}
}

// A master that answered is not unreachable: a peer failing the membership pin, or an answer this
// host could not record, never falls back to the disk lock.
func TestAnsweringMasterNeverFallsBackToTheDiskLock(t *testing.T) {
	lab, _, member, _ := diskLockLab(t, nil)
	// The member's master address now reaches a host with another identity: itself.
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(member)
	if err == nil {
		state.MasterURL = lab.origin["member-1"]
		err = saveClusterPeer(member, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	_, err = AdmitClusterVMExecution(context.Background(), member, labPower(member, labVMB, "start"))
	var identity clusterPeerIdentityError
	if !errors.As(err, &identity) || startPermit(t, member, labVMB) != nil {
		t.Fatalf("start with a master failing its identity pin = %v, permit %v", err, startPermit(t, member, labVMB))
	}
	persistence := &url.Error{Op: "Post", URL: "https://master.example.test", Err: &clusterHostLivenessPersistenceError{errors.New("disk full")}}
	if clusterMasterUnreachable(persistence) || !clusterMasterUnreachable(&url.Error{Op: "Post", URL: "https://master.example.test", Err: io.EOF}) {
		t.Fatal("an answer this host could not record was treated as no answer, or no answer as one")
	}
}

// A rollout's guest start that fails after its admission hands the admission back: no permit is
// left behind.
func TestRolloutStartWithoutTheMasterReleasesItsAdmissionOnFailure(t *testing.T) {
	lab, _, member, _ := diskLockLab(t, nil)
	lab.powerOff("master-1")
	joins := 0
	setAgentSeam(t, &joinClusterVMStorageLease, func(ctx context.Context, _ *Store, _ protocol.VMCreateSpec, _ []protocol.StorageRegistration, _ bool) (context.Context, error) {
		if joins++; joins > 1 {
			return nil, errors.New("this host has not joined every VM storage lockspace")
		}
		return ctx, nil
	})
	if err := (localClusterUpdateGuests{member}).Start(context.Background(), "op-rollout-start", labVMB); err == nil {
		t.Fatal("the rollout start succeeded without its execution context")
	}
	if startPermit(t, member, labVMB) != nil {
		t.Fatalf("the failed rollout start left its permit: %v", startPermit(t, member, labVMB))
	}
}

// startPermit is the one-use start permit and the admission Core holds for vmID on s, or nil.
func startPermit(t *testing.T, s *Store, vmID string) map[string]any {
	t.Helper()
	read := func(dir string) map[string]any {
		b, err := os.ReadFile(filepath.Join(s.dir, dir, vmID+".json"))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		var record map[string]any
		if err == nil {
			err = json.Unmarshal(b, &record)
		}
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	permit, admission := read("cluster/vm-permits"), read("cluster/vm-admissions")
	if !reflect.DeepEqual(permit, admission) {
		t.Fatalf("start permit %v does not match its admission %v", permit, admission)
	}
	return permit
}

// With its master unreachable, the owner starts a shared VM whose every disk a disk lock covers,
// writing the start permit itself and joining the storage lease; the master's record settles
// from its inventory. Without that coverage, or for a master refusal, it starts nothing.
func TestOwnerStartsADiskLockedSharedVMWithoutItsMaster(t *testing.T) {
	ctx := context.Background()
	lab, master, member, joined := diskLockLab(t, labStorageLease("cluster-1", "repo-1"))
	lab.powerOff("master-1")
	for _, id := range []string{labVMA, labVMB} {
		finish, err := AdmitClusterVMExecution(ctx, member, labPower(member, id, "start"))
		if err != nil {
			t.Fatalf("start of %s on a disk lock with the master powered off: %v", id, err)
		}
		permit := startPermit(t, member, id)
		if permit == nil || permit["cluster_id"] != "cluster-1" || permit["host_id"] != "member-1" || permit["epoch"] != float64(1) || len(permit["permit"].(string)) != 64 {
			t.Fatalf("start permit of %s = %v", id, permit)
		}
		if _, err := clusterVMCommandExecutionContext(ctx, member, labPower(member, id, "start")); err != nil {
			t.Fatalf("execution context of %s: %v", id, err)
		}
		// A start that fails leaves no permit a later start could use.
		if err := finish(protocol.Result{Status: "failed"}, nil); err != nil || startPermit(t, member, id) != nil {
			t.Fatalf("failed start of %s: %v, permit %v", id, err, startPermit(t, member, id))
		}
	}
	// Both lease joins were made for the admission and for the execution.
	if !slices.Equal(*joined, []string{labVMA, labVMA, labVMB, labVMB}) {
		t.Fatalf("storage lease joins = %v", *joined)
	}
	for _, id := range []string{labVMC, labVMD} {
		_, err := AdmitClusterVMExecution(ctx, member, labPower(member, id, "start"))
		if err == nil || !strings.Contains(err.Error(), "no disk lock covers") || startPermit(t, member, id) != nil {
			t.Fatalf("start of uncovered %s without the master = %v", id, err)
		}
	}
	lab.powerOn("master-1")
	if record := clusterVMRecords(t, master)[labVMA]; record.State != "stopped" || record.PendingStartOperationID != "" || record.Epoch != 1 {
		t.Fatalf("a start without the master wrote its record: %+v", record)
	}
	// The master records the run from the owner's next inventory.
	registerMemberStorageOnMaster(t, master, member)
	t.Setenv("NEX_TEST_STATE", "running")
	if err := PublishClusterVMInventory(ctx, member); err != nil {
		t.Fatalf("inventory after the master returned: %v", err)
	}
	if record := clusterVMRecords(t, master)[labVMA]; record.State != "running" || record.HostID != "member-1" || record.PendingStartOperationID != "" {
		t.Fatalf("the master's record after the owner's inventory: %+v", record)
	}
	t.Setenv("NEX_TEST_STATE", "shut off")
	// A refusal is the master's answer: it never falls back to the disk lock.
	lab.drop("master-1", "!"+clusterVMPath)
	if _, err := AdmitClusterVMExecution(ctx, member, labPower(member, labVMA, "start")); err == nil || !strings.Contains(err.Error(), "refused") || startPermit(t, member, labVMA) != nil {
		t.Fatalf("start refused by the master = %v", err)
	}
	// The real join checks the NFS mount, which this test host does not have: no lockspace, no start.
	lab.powerOff("master-1")
	setAgentSeam(t, &joinClusterVMStorageLease, clusterVMStorageLeaseContext)
	if _, err := AdmitClusterVMExecution(ctx, member, labPower(member, labVMA, "start")); err == nil || !strings.Contains(err.Error(), "not mounted") || startPermit(t, member, labVMA) != nil {
		t.Fatalf("start without the storage lease lockspace = %v", err)
	}
}

// Without its master, the owner still refuses a covered shared VM its own records refuse: one
// its verified replica names another owner of, one the cluster's lease was never prepared for or
// that this host never learned, and every shared VM on a superseded host.
func TestSharedVMStartWithoutTheMasterKeepsItsRefusals(t *testing.T) {
	ctx := context.Background()
	start := func(member *Store, id string) error {
		t.Helper()
		_, err := AdmitClusterVMExecution(ctx, member, labPower(member, id, "start"))
		if err == nil && startPermit(t, member, id) == nil {
			t.Fatalf("start of %s was admitted without a permit", id)
		}
		return err
	}
	for _, name := range []string{"no lease", "unprepared lease"} {
		var lease *protocol.ClusterStorageLeaseConfig
		if name == "unprepared lease" {
			lease = labStorageLease("cluster-1", "repo-1")
		}
		lab, _, member, _ := diskLockLab(t, lease)
		if lease != nil {
			// A join or a lease change resets the preparation, which waits for every ready member;
			// a replica taken in between holds the lease unprepared.
			replica, err := loadClusterReplica(member)
			if err == nil {
				replica.Replica.Membership.StorageLease.PreparedGeneration = 0
				err = saveClusterReplica(member, *replica)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		lab.powerOff("master-1")
		if err := start(member, labVMA); err == nil || !strings.Contains(err.Error(), "no disk lock covers") {
			t.Fatalf("%s: NFS start = %v", name, err)
		}
		if err := start(member, labVMB); err != nil {
			t.Fatalf("%s: shared LVM start = %v", name, err)
		}
	}

	// The master prepared a lease this member never received.
	lab, master, member, _ := diskLockLab(t, nil)
	setLabStorageLease(t, master, labStorageLease("cluster-1", "repo-1"))
	lab.powerOff("master-1")
	if err := start(member, labVMA); err == nil || !strings.Contains(err.Error(), "no disk lock covers") {
		t.Fatalf("NFS start with a lease the member never learned = %v", err)
	}

	lab, master, member, _ = diskLockLab(t, labStorageLease("cluster-1", "repo-1"))
	replica, err := loadClusterReplica(member)
	if err == nil {
		replica.Verified = false
		err = saveClusterReplica(member, *replica)
	}
	if err != nil {
		t.Fatal(err)
	}
	lab.powerOff("master-1")
	for _, id := range []string{labVMA, labVMB} {
		if err := start(member, id); err == nil || !strings.Contains(err.Error(), "no verified copy") {
			t.Fatalf("start of %s from an unverified replica = %v", id, err)
		}
		// The coverage reads only a verified replica addressed to this host, on its own as well.
		if clusterVMDiskLockCovered(member, clusterVMRecords(t, master)[id].Spec) {
			t.Fatalf("an unverified replica covered %s", id)
		}
	}
	replica.Verified, replica.Replica.MemberHostID = true, "master-1"
	if err := saveClusterReplica(member, *replica); err != nil {
		t.Fatal(err)
	}
	if clusterVMDiskLockCovered(member, clusterVMRecords(t, master)[labVMB].Spec) {
		t.Fatal("a replica addressed to another host covered a VM")
	}

	lab, master, member, _ = diskLockLab(t, labStorageLease("cluster-1", "repo-1"))
	record := clusterVMRecords(t, master)[labVMB]
	record.HostID = "master-1"
	writeClusterVMRecord(t, master, record)
	pushReplicas(t, master)
	lab.powerOff("master-1")
	if err := start(member, labVMB); err == nil || !strings.Contains(err.Error(), "owned by host master-1") {
		t.Fatalf("start of a VM the replica names another owner of = %v", err)
	}
	markClusterAuthoritySuperseded(member)
	if err := start(member, labVMA); err == nil || !strings.Contains(err.Error(), "another host became the cluster master") {
		t.Fatalf("start of a shared VM on a superseded host = %v", err)
	}
}

// The disk lock, not the master, refuses a second runner: a start admitted without the master runs
// the engine, whose exclusive activation of the VM's shared LVM volumes fails while another host
// holds them, before libvirt is asked to start anything; the failed start leaves no permit.
func TestDiskLockRefusesAStartWithoutTheMasterWhileAnotherHostRunsTheVM(t *testing.T) {
	ctx := context.Background()
	lab, _, member, _ := diskLockLab(t, nil)
	lab.powerOff("master-1")
	activations := fakeLVM(t, labVMB)
	virsh := autostartVirsh(t, labVMA, labVMB, labVMC, labVMD)
	start := labPower(member, labVMB, "start")
	finish, err := AdmitClusterVMExecution(ctx, member, start)
	if err != nil || startPermit(t, member, labVMB) == nil {
		t.Fatalf("admission without the master: %v", err)
	}
	executionCtx, err := clusterVMCommandExecutionContext(ctx, member, start)
	if err != nil {
		t.Fatal(err)
	}
	result, err := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir)).Execute(executionCtx, start, nil)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "another host may be running it") {
		t.Fatalf("start while another host holds the volumes = %+v, %v", result, err)
	}
	if calls := activations(); !strings.Contains(calls, "--activate ey nex_0123456789abcdef0123456789abcdef/nex-"+labVMB+"-disk0") {
		t.Fatalf("exclusive activation was not attempted: %q", calls)
	}
	if slices.Contains(virsh(), "start "+labVMB) {
		t.Fatal("libvirt was asked to start a VM whose volumes another host holds")
	}
	if err := finish(result, nil); err != nil || startPermit(t, member, labVMB) != nil {
		t.Fatalf("failed start: %v, permit %v", err, startPermit(t, member, labVMB))
	}
}

// A member that reboots while its master is down autostarts the shared guests a disk lock covers,
// each with a permit Core wrote, and leaves the others for the master.
func TestAutostartStartsDiskLockedSharedGuestsWithoutTheMaster(t *testing.T) {
	lab, master, member, _ := diskLockLab(t, labStorageLease("cluster-1", "repo-1"))
	writeAutostart := func(id string) {
		t.Helper()
		spec := clusterVMRecords(t, master)[id].Spec
		spec.Autostart = true
		writeAppliedClusterVMSpec(t, member, spec)
	}
	for _, id := range []string{labVMA, labVMB, labVMC, labVMD} {
		writeAutostart(id)
	}
	lab.powerOff("master-1")
	const boot = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	setClusterVMAutostartBootID(t, boot)
	started := []string{}
	setAgentSeam(t, &executeClusterVMAutostart, func(_ context.Context, _ *vmhost.ManagedEngine, command protocol.Command) (protocol.Result, error) {
		if startPermit(t, member, command.Power.VMID) == nil {
			t.Fatalf("%s started without a permit", command.Power.VMID)
		}
		started = append(started, command.Power.VMID)
		return protocol.Result{OperationID: command.OperationID, Status: "succeeded"}, nil
	})
	for range 2 {
		ReconcileClusterVMAutostart(context.Background(), member)
	}
	slices.Sort(started)
	if !slices.Equal(started, []string{labVMA, labVMB}) {
		t.Fatalf("autostart without the master started %v, want the disk-locked guests once", started)
	}
	for _, id := range []string{labVMC, labVMD} {
		if autostartAttempted(t, member, id, boot) || startPermit(t, member, id) != nil {
			t.Fatalf("an uncovered guest %s spent its boot attempt or holds a permit", id)
		}
	}
}

// A host returning with a VM the master records on another host holds only that VM's record: the
// master keeps its owner, and the returning host's other VMs and the other hosts still settle.
func TestMasterHoldsOnlyTheConflictingVMFromAReturningHost(t *testing.T) {
	lab := newTransferLab(t, 2)
	master := lab.host("master-1")
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	moved, kept, created, other := labSpec(labVMA, "member-2"), labSpec(labVMB, "member-1"), labSpec(labVMC, "member-1"), labSpec(labVMD, "member-2")
	writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: labVMA, HostID: "member-2", State: "stopped", Epoch: 3, Spec: moved})
	writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: labVMB, HostID: "member-1", State: "stopped", Epoch: 1, Spec: kept})
	writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: labVMD, HostID: "member-2", State: "stopped", Epoch: 1, Spec: other})
	stale := labSpec(labVMA, "member-1")
	report := func(host string, vms []protocol.VMCreateSpec, observed map[string]string) clusterVMInventory {
		return clusterVMInventory{HostID: host, Generation: membership.Generation, VMs: vms, Storage: map[string]protocol.StorageIdentity{},
			Observed: observed, ObservedAt: time.Now().UTC()}
	}
	publish := func(inventories ...clusterVMInventory) map[string]clusterVMRecord {
		t.Helper()
		for _, inv := range inventories {
			if err := recordClusterVMInventory(master, membership, inv); err != nil {
				t.Fatalf("inventory of %s: %v", inv.HostID, err)
			}
		}
		return clusterVMRecords(t, master)
	}
	records := publish(
		report("master-1", []protocol.VMCreateSpec{}, map[string]string{}),
		// The owner sees labVMA shut off, but member-1, cut off while the cluster moved it to
		// member-2, still defines it and runs it.
		report("member-2", []protocol.VMCreateSpec{moved, other}, map[string]string{labVMA: "shut off", labVMD: "running"}),
		report("member-1", []protocol.VMCreateSpec{stale, kept, created}, map[string]string{labVMA: "running", labVMB: "running", labVMC: "running"}),
	)
	if got := records[labVMA]; got.HostID != "member-2" || got.Epoch != 3 || !reflect.DeepEqual(got.Spec, moved) || got.State != "unknown" {
		t.Fatalf("conflicting VM record: %+v", got)
	}
	for id, host := range map[string]string{labVMB: "member-1", labVMC: "member-1", labVMD: "member-2"} {
		if got := records[id]; got.HostID != host || got.State != "running" {
			t.Fatalf("record of %s next to the conflict: %+v", id, got)
		}
	}
	// Once the other copy is off, the owner's next report settles the state.
	publish(report("member-1", []protocol.VMCreateSpec{stale, kept, created}, map[string]string{labVMA: "shut off", labVMB: "running", labVMC: "running"}))
	if got := publish(report("member-2", []protocol.VMCreateSpec{moved, other}, map[string]string{labVMA: "shut off", labVMD: "running"}))[labVMA]; got.State != "stopped" || got.HostID != "member-2" {
		t.Fatalf("record once the other copy stopped: %+v", got)
	}
}

// The master's record of a member's local VMs follows the member's inventory: a VM created and
// one edited twice while the master was down, the state they run in, and a deletion.
func TestMasterSettlesLocalVMChangesFromMemberInventory(t *testing.T) {
	const created, deleted = "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	edited := labSpec(labVMA, "member-1")
	writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: labVMA, HostID: "member-1", State: "stopped", Epoch: 1, Spec: edited})
	writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: deleted, HostID: "member-1", State: "stopped", Epoch: 1, Spec: labSpec(deleted, "member-1")})
	edited.Revision, edited.Memory.SizeMiB, edited.Autostart = edited.Revision+2, 2048, true
	report := clusterVMInventory{
		HostID: "member-1", Generation: membership.Generation, VMs: []protocol.VMCreateSpec{edited, labSpec(created, "member-1")},
		Deleted: []string{deleted}, Storage: map[string]protocol.StorageIdentity{}, Local: []string{labVMA, created},
		Observed: map[string]string{labVMA: "running", created: "running"}, ObservedAt: time.Now().UTC(),
	}
	own := clusterVMInventory{HostID: "master-1", Generation: membership.Generation, VMs: []protocol.VMCreateSpec{},
		Storage: map[string]protocol.StorageIdentity{}, Observed: map[string]string{}, ObservedAt: time.Now().UTC()}
	for _, inv := range []clusterVMInventory{own, report} {
		if err = recordClusterVMInventory(master, membership, inv); err != nil {
			t.Fatalf("inventory of %s: %v", inv.HostID, err)
		}
	}
	records := clusterVMRecords(t, master)
	if got := records[labVMA]; !reflect.DeepEqual(got.Spec, edited) || !got.Autostart || got.State != "running" {
		t.Fatalf("edited local VM record: %+v", got)
	}
	if got := records[created]; got.HostID != "member-1" || got.State != "running" {
		t.Fatalf("created local VM record: %+v", got)
	}
	if _, ok := records[deleted]; ok {
		t.Fatal("a deleted local VM kept its record")
	}
}

// A local start and a move of the same VM never both proceed. A start admitted before the move
// reached this host is refused under the operations lock once the move's record is here, and a
// move's export that finds the guest started while it waited for that lock refuses.
func TestLocalStartAndMoveNeverBothProceed(t *testing.T) {
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	virshLog := autostartVirsh(t, labVMA)
	ctx := context.Background()
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	local := labLocalSpec(t, member, labVMA)
	writeLabLocalVM(t, member, local)
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: labVMA, HostID: "member-1", State: "stopped", Epoch: 1, Spec: local}
	writeClusterVMRecord(t, master, record)
	pushReplicas(t, master)

	start := labPower(member, labVMA, "start")
	if _, err := AdmitClusterVMExecution(ctx, member, start); err != nil {
		t.Fatalf("local start admission: %v", err)
	}
	executionCtx, err := clusterVMCommandExecutionContext(ctx, member, start)
	if err != nil {
		t.Fatal(err)
	}
	// The move is requested and its record reaches the source before the admitted start runs.
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "op-move", SourceHostID: "member-1", TargetHostID: "master-1", Stage: clusterVMMigratePrepare}
	writeClusterVMRecord(t, master, record)
	pushReplicas(t, master)
	result, err := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir)).Execute(executionCtx, start, nil)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "being moved") {
		t.Fatalf("an admitted local start ran after its move was recorded: %+v, %v", result, err)
	}
	if slices.Contains(virshLog(), "start "+labVMA) {
		t.Fatal("libvirt was asked to start a VM whose move was recorded")
	}

	// The other order: the guest was started while the export waited for the operations lock.
	dir := t.TempDir()
	script := "#!/bin/sh\nshift 2\ncase \"$1\" in\n  list) echo " + labVMA + " ;;\n  domstate) if [ -e " + dir + "/seen ]; then echo running; else touch " + dir + "/seen; echo 'shut off'; fi ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	_, err = nativeClusterVMMigrate{}.export(ctx, member, clusterVMMigrateStep{Step: "export", OperationID: "op-move", VMID: labVMA, Spec: &local})
	if err == nil || !strings.Contains(err.Error(), "changed state") {
		t.Fatalf("a relocation exported a guest started while it waited: %v", err)
	}
}

// With its master powered off, a member takes, reverts, deletes and renames snapshots of its
// local VM from its own journal, and the master's catalogue shows them once it can read the
// member's inventory.
func TestMemberSnapshotsItsLocalVMWithoutItsMaster(t *testing.T) {
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	autostartVirsh(t, labVMA, labVMB)
	ctx := context.Background()
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	local := labLocalSpec(t, member, labVMA)
	writeLabLocalVM(t, member, local)
	sharedRepo := labSharedStorage(t)
	writeAppliedClusterStorage(t, master, sharedRepo)
	sharedRepo.HostID = "member-1"
	writeAppliedClusterStorage(t, member, sharedRepo)
	shared := labSpec(labVMB, "member-1")
	writeAppliedClusterVMSpec(t, member, shared)
	for _, spec := range []protocol.VMCreateSpec{local, shared} {
		writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: spec.ID, HostID: "member-1", State: "stopped", Epoch: 1, Spec: spec})
	}
	pushReplicas(t, master)

	// The member's journal holds two points of the local VM; this stands in for libvirt.
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(local)
	if err != nil {
		t.Fatal(err)
	}
	point := func(id, name string) protocol.ClusterVMSnapshot {
		reservation, err := clusterVMRecoveryReservationFor(clusterVMRecord{ClusterID: "cluster-1", VMID: labVMA, HostID: "member-1", Epoch: 1, Spec: local}, id, "snapshot-create", strings.Repeat("c", 64), 1)
		if err != nil {
			t.Fatal(err)
		}
		descriptor := snapshotDescriptorForTest(reservation, name, "")
		descriptor.Dependencies = &dependencies
		return descriptor
	}
	journal := []protocol.ClusterVMSnapshot{point("snapshot-first", "first"), point("snapshot-second", "second")}
	renamed := map[string]bool{}
	previous := localSnapshotJournal
	t.Cleanup(func() { localSnapshotJournal = previous })
	localSnapshotJournal.read = func(*vmhost.ManagedEngine) (vmhost.LocalVMJournal, error) {
		return vmhost.LocalVMJournal{Catalogs: map[string][]protocol.ClusterVMSnapshot{labVMA: slices.Clone(journal)}, Renamed: maps.Clone(renamed)}, nil
	}
	localSnapshotJournal.rename = func(_ *vmhost.ManagedEngine, _ context.Context, _ string, req protocol.VMSnapshotRequest) error {
		i := slices.IndexFunc(journal, func(p protocol.ClusterVMSnapshot) bool { return p.ID == req.SnapshotID })
		journal[i].Name, journal[i].Description, renamed[req.SnapshotID] = req.Name, req.Description, true
		return nil
	}
	lab.powerOff("master-1")

	listed, err := ListClusterVMSnapshots(ctx, member, labVMA)
	if err != nil || !reflect.DeepEqual(listed, journal) {
		t.Fatalf("local catalogue with the master powered off: %+v (%v)", listed, err)
	}
	// Stats reads bypass the Run queue and the master. The member answers from
	// its replica for shared VMs.
	ask := func(vmID string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		statsChannelHandler(http.NotFoundHandler(), member).ServeHTTP(w, httptest.NewRequest("GET", "/vm-snapshots?vm_id="+vmID, nil))
		return w
	}
	if w := ask(labVMA); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listed) != nil || !reflect.DeepEqual(listed, journal) {
		t.Fatalf("stats channel list of the local VM: %d %s", w.Code, w.Body.String())
	}
	if w := ask(labVMB); w.Code != 200 || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("stats channel list of the shared VM: %d %s", w.Code, w.Body.String())
	}
	if w := ask("not-a-vm"); w.Code != 400 {
		t.Fatalf("stats channel list of an invalid VM: %d %s", w.Code, w.Body.String())
	}
	reserve := func(kind, name string, target *protocol.ClusterVMSnapshot) (protocol.ClusterVMRecoveryReservation, error) {
		command := protocol.Command{OperationID: "snapshot-op-" + kind, Kind: kind, VM: &local, Snapshot: &protocol.VMSnapshotRequest{Name: name, Target: target}}
		return reserveLocalClusterVMSnapshot(ctx, member, command, 2, strings.Repeat("e", 64), time.Now().UTC(), &local)
	}
	if reservation, err := reserve("snapshot-create", "third", nil); err != nil || reservation.Valid() != nil || reservation.AdmissionRefusal != "" {
		t.Fatalf("local create reservation: %+v (%v)", reservation, err)
	}
	if reservation, err := reserve("snapshot-create", "FIRST", nil); err != nil || reservation.AdmissionRefusal != "name-in-use" {
		t.Fatalf("a local create reused a point's name: %+v (%v)", reservation, err)
	}
	for _, kind := range []string{"snapshot-revert", "snapshot-delete"} {
		if reservation, err := reserve(kind, "", &journal[0]); err != nil || reservation.Valid() != nil || reservation.TargetSnapshotID != journal[0].ID {
			t.Fatalf("local %s reservation: %+v (%v)", kind, reservation, err)
		}
		stale := journal[0]
		stale.Name = "not the current entry"
		if _, err := reserve(kind, "", &stale); err == nil {
			t.Fatalf("a local %s bound a point the catalogue does not hold", kind)
		}
	}
	kick := make(chan struct{}, 1)
	clusterVMInventoryKicks.Store(member.dir, kick)
	defer clusterVMInventoryKicks.CompareAndDelete(member.dir, kick)
	if _, err := UpdateClusterVMSnapshotMetadata(ctx, member, labVMA, journal[0].ID, "before upgrade", "kept"); err != nil {
		t.Fatalf("local rename with the master powered off: %v", err)
	}
	// The master learns the new name from this host's inventory, sent at once.
	select {
	case <-kick:
	default:
		t.Fatal("a local rename did not send this host's inventory to the master")
	}
	if _, err := UpdateClusterVMSnapshotMetadata(ctx, member, labVMA, journal[0].ID, "second", ""); err == nil {
		t.Fatal("a local rename took another point's name")
	}
	if record, err := localClusterVMSnapshotRecord(ctx, member, labVMB); err != nil || record != nil {
		t.Fatalf("a shared VM's snapshots were taken over locally: %+v (%v)", record, err)
	}
	if _, err := ListClusterVMSnapshots(ctx, member, labVMB); err == nil {
		t.Fatal("a shared VM's catalogue was read without its master")
	}

	// The master comes back and settles its catalogue from the member's inventory.
	lab.powerOn("master-1")
	if err := PublishClusterVMInventory(ctx, master); err != nil && !errors.Is(err, errClusterVMInventoryIncomplete) {
		t.Fatalf("master inventory: %v", err)
	}
	if err := PublishClusterVMInventory(ctx, member); err != nil {
		t.Fatalf("member inventory: %v", err)
	}
	if got := clusterVMRecords(t, master)[labVMA].Snapshots; !reflect.DeepEqual(got, journal) || got[0].Name != "before upgrade" {
		t.Fatalf("master catalogue after the member reported: %+v, want %+v", got, journal)
	}
}

// localVMLab is a member with one local VM whose master recorded it, and the member holding that
// record in its verified replica.
func localVMLab(t *testing.T) (*transferLab, *Store, *Store, protocol.VMCreateSpec) {
	t.Helper()
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	autostartVirsh(t, labVMA)
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	local := labLocalSpec(t, member, labVMA)
	writeLabLocalVM(t, member, local)
	writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: labVMA, HostID: "member-1", State: "stopped", Epoch: 1, Spec: local})
	pushReplicas(t, master)
	return lab, master, member, local
}

// recordOnMaster changes the master's record of labVMA and pushes it to the member.
func recordOnMaster(t *testing.T, master *Store, change func(*clusterVMRecord)) {
	t.Helper()
	record := clusterVMRecords(t, master)[labVMA]
	change(&record)
	writeClusterVMRecord(t, master, record)
	pushReplicas(t, master)
}

// A local VM's snapshots taken while the master was down reach it only with the owner's report.
// A relocation that started before then carries no points, so the source refuses to export the
// VM until its history matches, and keeps the points; so does a cross-site move's export.
func TestMoveOfALocalVMWaitsForItsSnapshotsToReachTheMaster(t *testing.T) {
	_, _, member, local := localVMLab(t)
	previousHost := clusterVMSnapshotHistoryHost
	clusterVMSnapshotHistoryHost = fakeSnapshotHistoryHost{history: protocol.ClusterVMSnapshotHistory{NativeSHA256: strings.Repeat("a", 64)}}
	t.Cleanup(func() { clusterVMSnapshotHistoryHost = previousHost })
	export := clusterVMMigrateStep{Step: "export", OperationID: "op-move", VMID: labVMA, Spec: &local}
	if _, err := (nativeClusterVMMigrate{}).export(context.Background(), member, export); err == nil || !strings.Contains(err.Error(), "differ from the history") {
		t.Fatalf("a relocation exported points the master does not hold: %v", err)
	}
	export.HistoryNativeSHA256 = strings.Repeat("a", 64)
	if _, err := (nativeClusterVMMigrate{}).export(context.Background(), member, export); err != nil {
		t.Fatalf("a relocation carrying the owner's history was refused: %v", err)
	}

	// A snapshot admitted before the move settles while the export waits for the operations lock:
	// the export sees the new point after the layout and refuses.
	counter := t.TempDir()
	stub := "#!/bin/sh\nshift 2\ncase \"$1\" in\n  checkpoint-list) echo ;;\n  list) echo " + labVMA + " ;;\n  domstate) echo x >> " + counter + "/reads; echo 'shut off' ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(counter, "virsh"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", counter+string(os.PathListSeparator)+os.Getenv("PATH"))
	clusterVMSnapshotHistoryHost = settlingSnapshotHistoryHost{reads: filepath.Join(counter, "reads"), before: strings.Repeat("a", 64), after: strings.Repeat("c", 64)}
	if _, err := (nativeClusterVMMigrate{}).export(context.Background(), member, export); err == nil || !strings.Contains(err.Error(), "differ from the history") {
		t.Fatalf("a relocation exported past a point that settled while it waited: %v", err)
	}

	l := newCrossSiteLab(t, "stopped")
	clusterVMSnapshotHistoryHost = fakeSnapshotHistoryHost{history: protocol.ClusterVMSnapshotHistory{NativeSHA256: strings.Repeat("b", 64)}}
	l.migrate("move-1", l.mustAccept("accept-1"))
	job := l.run(l.src, func(job *crossSiteOutgoing) bool { return strings.Contains(job.Error, "differ from the history") })
	if job.Done || job.SourceCopy != "" || l.host.called("release") != 0 {
		t.Fatalf("a cross-site move went on without the owner's points: %+v", job)
	}
}

// settlingSnapshotHistoryHost shows one history until the export's second libvirt state read,
// the one after its layout, then another: a snapshot that settled while the export waited for
// the operations lock to take that layout.
type settlingSnapshotHistoryHost struct{ reads, before, after string }

func (h settlingSnapshotHistoryHost) native(context.Context, *Store, string) (string, error) {
	if b, _ := os.ReadFile(h.reads); bytes.Count(b, []byte("x")) < 2 {
		return h.before, nil
	}
	return h.after, nil
}

func (settlingSnapshotHistoryHost) export(context.Context, *Store, string, string) (protocol.ClusterVMSnapshotHistory, map[string][]byte, error) {
	return protocol.ClusterVMSnapshotHistory{}, nil, nil
}

// A local VM's catalogue the owner reports is recorded only while the cluster's records still
// fit, and an owner's report that would not fit the peer body drops the catalogues, never the
// rest. Its own snapshot reservation is bounded by the same records.
func TestLocalSnapshotCataloguesStayWithinTheClusterRecordLimit(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	report := clusterVMInventory{HostID: "member-1", Generation: membership.Generation, Storage: map[string]protocol.StorageIdentity{},
		Observed: map[string]string{}, Snapshots: map[string][]protocol.ClusterVMSnapshot{}, ObservedAt: time.Now().UTC()}
	for i := range 48 {
		id := fmt.Sprintf("%08d-0000-4000-8000-000000000000", i)
		spec := labSpec(id, "member-1")
		writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: id, HostID: "member-1", State: "stopped", Epoch: 1, Spec: spec})
		reservation, err := clusterVMRecoveryReservationFor(clusterVMRecord{ClusterID: "cluster-1", VMID: id, HostID: "member-1", Epoch: 1, Spec: spec}, "point", "snapshot-create", strings.Repeat("c", 64), 1)
		if err != nil {
			t.Fatal(err)
		}
		for j := range clusterVMSnapshotLimit {
			point := snapshotDescriptorForTest(reservation, fmt.Sprintf("point %d", j), strings.Repeat("d", 512))
			point.ID = fmt.Sprintf("point-%02d", j)
			report.Snapshots[id] = append(report.Snapshots[id], point)
		}
		report.VMs, report.Local, report.Observed[id] = append(report.VMs, spec), append(report.Local, id), "shut off"
	}
	if body, err := marshalClusterVMInventory(report); err != nil || bytes.Contains(body, []byte(`"snapshots"`)) || !bytes.Contains(body, []byte(`"local"`)) {
		t.Fatalf("an oversized report did not drop only its catalogues: %d bytes, %v", len(body), err)
	}
	own := clusterVMInventory{HostID: "master-1", Generation: membership.Generation, VMs: []protocol.VMCreateSpec{}, Storage: map[string]protocol.StorageIdentity{}, Observed: map[string]string{}, ObservedAt: time.Now().UTC()}
	for _, inv := range []clusterVMInventory{own, report} {
		if err := recordClusterVMInventory(master, membership, inv); err != nil {
			t.Fatalf("inventory of %s: %v", inv.HostID, err)
		}
	}
	records := clusterVMRecords(t, master)
	adopted := 0
	for _, record := range records {
		if len(record.Snapshots) != 0 {
			adopted++
		}
	}
	if b, err := json.Marshal(records); err != nil || len(b) > protocol.ClusterReplicaLimit || adopted == 0 || adopted == len(report.Local) {
		t.Fatalf("adopted %d of %d catalogues into %d bytes (%v)", adopted, len(report.Local), len(b), err)
	}
	// A VM whose catalogue did not fit cannot grow it locally either.
	for _, id := range report.Local {
		if record := records[id]; len(record.Snapshots) == 0 {
			record.Snapshots = report.Snapshots[id]
			if err := clusterVMRecordFits(master, record); !errors.Is(err, errClusterVMReplicaFull) {
				t.Fatalf("a local reservation would grow the records past the limit: %v", err)
			}
			break
		}
	}
}

// A member sizes a local VM's record as the master does, against the whole authority replica it
// holds, and trusts that replica only once it has verified it.
func TestMemberRecordFitsSizesTheWholeVerifiedReplica(t *testing.T) {
	_, _, member, local := localVMLab(t)
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: labVMA, HostID: "member-1", State: "stopped", Epoch: 1, Spec: local}
	if err := clusterVMRecordFits(member, record); err != nil {
		t.Fatalf("a small record was refused: %v", err)
	}
	reservation, err := clusterVMRecoveryReservationFor(record, "point", "snapshot-create", strings.Repeat("c", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	for i := range clusterVMSnapshotLimit {
		point := snapshotDescriptorForTest(reservation, fmt.Sprintf("point %d", i), strings.Repeat("d", 512))
		point.ID = fmt.Sprintf("point-%02d", i)
		record.Snapshots = append(record.Snapshots, point)
	}
	// The other sections nearly fill the replica: the catalogue fits the VMs section alone, not the replica.
	stored, err := loadClusterReplica(member)
	if err != nil || stored == nil {
		t.Fatalf("the member holds no replica: %v", err)
	}
	stored.Replica.NICRefusals = json.RawMessage(strconv.Quote("x"))
	base, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	stored.Replica.NICRefusals = json.RawMessage(strconv.Quote(strings.Repeat("x", protocol.ClusterReplicaLimit-len(base)-600)))
	if err := saveClusterReplica(member, *stored); err != nil {
		t.Fatal(err)
	}
	if err := clusterVMRecordFits(member, record); !errors.Is(err, errClusterVMReplicaFull) {
		t.Fatalf("a catalogue the whole replica cannot hold was accepted: %v", err)
	}
	stored.Verified = false
	if err := saveClusterReplica(member, *stored); err != nil {
		t.Fatal(err)
	}
	if err := clusterVMRecordFits(member, record); err == nil || errors.Is(err, errClusterVMReplicaFull) {
		t.Fatalf("an unverified replica was trusted: %v", err)
	}
}

// A backup or restore of a VM fences its deletion, and a clone of it a move, on a member from its
// own records.
func TestLocalVMRefusesClonesAndBackupsInFlight(t *testing.T) {
	lab, _, member, _ := localVMLab(t)
	deletion := protocol.Command{OperationID: "op-delete", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: labVMA, ClusterID: "cluster-1", HostID: "member-1"}}
	// The member reads its journal as last saved, never the main loop's live map.
	saved := member.State.Journal
	member.State.Journal = map[string]JournalEntry{"backup-1": {Command: &protocol.Command{OperationID: "backup-1", Kind: protocol.BackupKindBackupNow, VM: &protocol.VMCreateSpec{ID: labVMA}}, Status: "pending"}}
	if err := member.Save(); err != nil {
		t.Fatal(err)
	}
	member.State.Journal = saved
	lab.powerOff("master-1")
	if _, err := AdmitClusterVMExecution(context.Background(), member, deletion); err == nil || !strings.Contains(err.Error(), "backup or restore") {
		t.Fatalf("a local delete passed a backup it runs: %v", err)
	}
	if err := member.Save(); err != nil {
		t.Fatal(err)
	}
	// A pending run a demoted master left on this member is not the member's to honour.
	if err := saveClusterBackupRun(member, protocol.BackupRun{OperationID: "stale-run", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1",
		VMID: labVMA, RepositoryID: "repo-1", Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if busy, err := localClusterVMBackupBusy(member, labVMA); busy || err != nil {
		t.Fatalf("a member honoured a stale master run: %t %v", busy, err)
	}
	// A clone's own journal entry is its hold: a move's first step waits for it, with no master.
	member.State.Journal = map[string]JournalEntry{"clone-1": {Command: &protocol.Command{OperationID: "clone-1", Kind: "snapshot-clone", VM: &protocol.VMCreateSpec{ID: labVMA}}, Status: "needs_attention"}}
	if err := member.Save(); err != nil {
		t.Fatal(err)
	}
	member.State.Journal = saved
	if err := localClusterVMBackupRefusal(member, labVMA); err == nil || !strings.Contains(err.Error(), "cloned") {
		t.Fatalf("a move's first step passed a clone of the VM: %v", err)
	}
	// A clone that has read its copy has released the VM: only its registration elsewhere remains.
	member.State.Journal = map[string]JournalEntry{"clone-1": {Command: &protocol.Command{OperationID: "clone-1", Kind: "snapshot-clone", VM: &protocol.VMCreateSpec{ID: labVMA}}, Status: "needs_attention", Released: true}}
	if err := member.Save(); err != nil {
		t.Fatal(err)
	}
	member.State.Journal = saved
	if err := localClusterVMBackupRefusal(member, labVMA); err != nil {
		t.Fatalf("a released clone still holds the VM: %v", err)
	}
	if hasUnsettledSnapshot(map[string]JournalEntry{"clone-1": {Command: &protocol.Command{OperationID: "clone-1", Kind: "snapshot-clone", VM: &protocol.VMCreateSpec{ID: labVMA}}, Status: "needs_attention", Released: true}}, labVMA) {
		t.Fatal("a released clone still holds the VM's snapshots")
	}
	// A clone only reads a point: the VM still starts while it copies.
	if _, err := AdmitClusterVMExecution(context.Background(), member, labPower(member, labVMA, "start")); err != nil {
		t.Fatalf("a held clone refused a local start: %v", err)
	}
}

// An update, delete or snapshot of a local VM admitted before a move's record reached its owner
// is refused under the managed operations lock once the move holds the VM.
func TestLocalOperationsAdmittedBeforeAMoveAreFenced(t *testing.T) {
	_, master, member, local := localVMLab(t)
	next := local
	next.Revision, next.Memory.SizeMiB = local.Revision+1, 1024
	commands := []protocol.Command{
		{OperationID: "op-update", Kind: "vm-update", VM: &next},
		{OperationID: "op-delete", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: labVMA, ClusterID: "cluster-1", HostID: "member-1"}},
	}
	contexts := make([]context.Context, len(commands))
	for i, cmd := range commands {
		var err error
		if contexts[i], err = clusterVMCommandExecutionContext(context.Background(), member, cmd); err != nil {
			t.Fatal(err)
		}
	}
	recordOnMaster(t, master, func(r *clusterVMRecord) {
		r.PendingMigration = &clusterVMPendingMigration{OperationID: "op-move", SourceHostID: "member-1", TargetHostID: "master-1", Stage: clusterVMMigratePrepare}
	})
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	for i, cmd := range commands {
		if result, err := engine.Execute(contexts[i], cmd, nil); err != nil || result.Status != "failed" || !strings.Contains(result.Error, "being moved") {
			t.Fatalf("an admitted local %s ran after its move was recorded: %+v, %v", cmd.Kind, result, err)
		}
	}
	snapshot := protocol.Command{OperationID: "snapshot-op", Kind: "snapshot-create", VM: &local, Snapshot: &protocol.VMSnapshotRequest{Name: "late"}}
	if _, err := reserveLocalClusterVMSnapshot(context.Background(), member, snapshot, 1, strings.Repeat("e", 64), time.Now().UTC(), nil); err == nil || !strings.Contains(err.Error(), "being moved") {
		t.Fatalf("a local snapshot reserved after its move was recorded: %v", err)
	}
}

// The master adopts a newer definition only for a VM its owner reports local, and an owner's
// unverified replica is no evidence that a VM is not being moved.
func TestLocalnessIsTheOwnersDecision(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	spec := labSpec(labVMA, "member-1")
	writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: labVMA, HostID: "member-1", State: "stopped", Epoch: 1, Spec: spec})
	spec.Revision++
	own := clusterVMInventory{HostID: "master-1", Generation: membership.Generation, VMs: []protocol.VMCreateSpec{}, Storage: map[string]protocol.StorageIdentity{}, Observed: map[string]string{}, ObservedAt: time.Now().UTC()}
	report := clusterVMInventory{HostID: "member-1", Generation: membership.Generation, VMs: []protocol.VMCreateSpec{spec}, Storage: map[string]protocol.StorageIdentity{}, Observed: map[string]string{labVMA: "shut off"}, ObservedAt: time.Now().UTC()}
	if err := recordClusterVMInventory(master, membership, own); err != nil {
		t.Fatal(err)
	}
	if err := recordClusterVMInventory(master, membership, report); err == nil || !strings.Contains(err.Error(), "conflicts with durable inventory") {
		t.Fatalf("the master adopted a definition its owner did not report local: %v", err)
	}
	report.Local = []string{labVMA}
	if err := recordClusterVMInventory(master, membership, report); err != nil || clusterVMRecords(t, master)[labVMA].Spec.Revision != spec.Revision {
		t.Fatalf("the master refused a definition its owner reports local: %v", err)
	}

	member := lab.host("member-1")
	pushReplicas(t, master)
	replica, err := loadClusterReplica(member)
	if err != nil || replica == nil {
		t.Fatalf("member replica: %v", err)
	}
	replica.Verified = false
	if err := saveClusterReplica(member, *replica); err != nil {
		t.Fatal(err)
	}
	if admitted, err := localClusterVMAdmission(member, labVMA, ""); admitted || err != nil {
		t.Fatalf("an unverified replica admitted a local operation: %t %v", admitted, err)
	}
	// The master's own records say the VM has a NIC on a private network: never local.
	private := protocol.NetworkRegistration{ID: "private-1", Name: "Private", ClusterID: "cluster-1", HostID: "master-1", Kind: "private", Generation: 1, Private: &protocol.PrivateNetwork{VNI: 1, MTU: 1450}}
	private.Source, _ = vmhost.PrivateNetworkDevices(private.ID)
	writeAppliedClusterNetwork(t, master, private)
	withNIC := report
	spec.Revision++
	withNIC.VMs = []protocol.VMCreateSpec{spec}
	withNIC.VMs[0].NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: private.ID, Model: "virtio", MAC: "52:54:00:00:00:01"}}
	if err := recordClusterVMInventory(master, membership, withNIC); err == nil {
		t.Fatal("the master adopted a definition with a private NIC its owner listed as local")
	}
}

// Attaching an ISO kept on cluster-shared storage needs the master, which reserves it against
// removal; one on the host's own storage does not.
func TestLocalVMAttachingASharedISONeedsTheMaster(t *testing.T) {
	_, _, member, local := localVMLab(t)
	shared := labSharedStorage(t)
	shared.HostID = "member-1"
	writeAppliedClusterStorage(t, member, shared)
	applied, _ := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir)).Applied(context.Background())
	var localPath string
	for _, s := range applied.Storage {
		if s.ID == "local-1" {
			localPath = s.Path
		}
	}
	if localPath == "" {
		t.Fatal("local-1 storage path not found")
	}
	body := make([]byte, 40<<10)
	copy(body[32769:], "CD001")
	writeISO := func(root, rel string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	writeISO(shared.Path, "nex/iso/iso-shared.iso")
	writeISO(localPath, "nex/iso/iso-local.iso")
	sharedID := protocol.MediaIDForFile(shared.ID, "nex/iso/iso-shared.iso")
	localID := protocol.MediaIDForFile("local-1", "nex/iso/iso-local.iso")
	for id, want := range map[string]bool{sharedID: false, localID: true} {
		next := local
		next.Revision, next.MediaID = local.Revision+1, id
		update := protocol.Command{OperationID: "op-" + id, Kind: "vm-update", VM: &next}
		if handled, _ := admitLocalClusterVM(context.Background(), member, update, next, nil, nil); handled != want {
			t.Fatalf("attaching %s was admitted locally: %t, want %t", id, handled, want)
		}
	}
}

// The agent journals a VM create with the folder Core makes from its name and ID, whatever the
// caller sent, so the master's placement records it; an edit sent without one keeps the folder.
func TestAgentJournalsTheFolderCoreChooses(t *testing.T) {
	s := &Store{dir: t.TempDir()}
	spec := *clusterVMTestSpec(labVMA, "member-1")
	spec.Name, spec.Folder = "Web  server", "Chosen-by-client-"+labVMA
	created := withVMFolder(s, protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &spec})
	if created.VM.Folder != "Web-server-"+labVMA || spec.Folder != "Chosen-by-client-"+labVMA {
		t.Fatalf("create folder %q (sent spec now %q)", created.VM.Folder, spec.Folder)
	}
	if again := withVMFolder(s, created); again.VM.Folder != created.VM.Folder {
		t.Fatal("a replayed create got another folder")
	}
	edit := spec
	edit.Folder = "Web-server-" + labVMA
	if got := withVMFolder(s, protocol.Command{Kind: "vm-update", VM: &edit}); got.VM.Folder != edit.Folder {
		t.Fatalf("an edit's folder was replaced with %q", got.VM.Folder)
	}
	// The folder is chosen once, as the command is journaled, so a retry compares without it: a
	// create Core may number again, and an edit sent without one.
	journaled := protocol.Command{OperationID: "edit-1", Kind: "vm-update", VM: &edit}
	retry := edit
	retry.Folder = ""
	if !commandsEqualForReplay(&journaled, &protocol.Command{OperationID: "edit-1", Kind: "vm-update", VM: &retry}) {
		t.Fatal("an edit's retry without its folder was refused as another command")
	}
	retry.Folder = "Other-" + labVMA
	if commandsEqualForReplay(&journaled, &protocol.Command{OperationID: "edit-1", Kind: "vm-update", VM: &retry}) {
		t.Fatal("an edit's retry naming another folder was taken as the same command")
	}
	numbered := *created.VM
	numbered.Folder = protocol.NumberedStorageFolder(created.VM.Folder, 1)
	if !commandsEqualForReplay(&created, &protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &numbered}) {
		t.Fatal("a create's retry with a newly numbered folder was refused")
	}
}

// A refused Secure Boot change that an earlier release recorded at the step that writes it held its VM
// for good. The next report releases the VM.
func TestReportReleasesVMHeldByRefusedSecureBootChange(t *testing.T) {
	const vmID, operation, reason = "11111111-1111-4111-8111-111111111111", "update-refused", "Secure Boot cannot be changed for this VM"
	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
	previous := *clusterVMTestSpec(vmID, "host-a")
	next := previous
	next.Revision, next.Autostart = 1, true
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: vmID, HostID: "host-a", State: "stopped", Epoch: 1, Spec: previous, PendingUpdate: &clusterVMPendingUpdate{OperationID: operation, Next: next}}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{vmID: record}}); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	writeManagedJournal(t, dir, "create", protocol.Command{OperationID: "create", Kind: "vm-create", VM: &previous})
	command := protocol.Command{OperationID: operation, Kind: "vm-update", VM: &next}
	b, err := json.Marshal(map[string]any{"command": command, "stage": "updating-secure-boot-vars", "result": protocol.Result{OperationID: operation, Status: "failed", Error: reason}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, operation+".json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	s.State.Journal[operation] = JournalEntry{Command: &command, Status: "needs_attention"}
	got := confirmClusterVMUpdateOutcomes(context.Background(), s, []protocol.ManagedOutcome{{OperationID: operation, Kind: "vm-update", ID: vmID, Status: "failed", Error: reason}}, []protocol.StorageRegistration{{ID: "repo-1", Kind: protocol.StorageKindNFS}})
	if got[0].Status != "failed" || got[0].Error != reason {
		t.Fatalf("reported task = %+v", got[0])
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record = state.VMs[vmID]
	later := previous
	later.Revision++
	if err = reserveClusterVMUpdate(&record, "host-a", "update-later", later); err != nil {
		t.Fatalf("the VM is still locked: %v", err)
	}
}

func TestClusterVMCreateOutcomeConfirmsOmittedSettings(t *testing.T) {
	_, member, server, _ := cpuPeerPair(t)
	raw := manifestSpec(manifestVMA, member.State.ClusterID, member.State.HostID, "net-lan")
	raw.CPU.Nested = nil
	raw.Disks[0].Cache = ""
	settled := raw
	protocol.KeepUnsentSettings(nil, &settled)
	if settled.CPU.Nested == nil || *settled.CPU.Nested || settled.Disks[0].Cache != "none" {
		t.Fatalf("settled create = nested %v, cache %q", settled.CPU.Nested, settled.Disks[0].Cache)
	}
	writeSnapshotTestVMJournalWithDisk(t, member, &settled, filepath.Join(t.TempDir(), "disk.qcow2"))
	repo := sharedClusterStorage()
	repo.ClusterID, repo.HostID = member.State.ClusterID, member.State.HostID
	writeAppliedClusterStorage(t, member, repo)
	bin := t.TempDir()
	script := "#!/bin/sh\ncase \" $* \" in\n*' list '*) echo '" + raw.ID + "';;\n*' domstate '*) echo 'shut off';;\n*' snapshot-list '*) :;;\n*' dominfo '*) echo 'Autostart: disable';;\n*' dumpxml '*) echo '<domain><os><nvram>/tmp/test-vars.fd</nvram></os></domain>';;\n*) echo 'unexpected native command' >&2; exit 1;;\nesac\n"
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	outer := protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &raw}
	member.State.Journal[outer.OperationID] = JournalEntry{Command: &outer, Status: "needs_attention", Error: "manifest receipt lost"}
	attempts := 0
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var inv clusterVMInventory
		if r.URL.Path != clusterVMPath+"inventory" || json.NewDecoder(r.Body).Decode(&inv) != nil || inv.RecoveryVMID != raw.ID {
			t.Errorf("wrong recovery confirmation request: %s, %+v", r.URL.Path, inv)
			w.WriteHeader(400)
			return
		}
		attempts++
		w.Header().Set(clusterVMRecoveryManifestHeader, raw.ID)
		w.WriteHeader(http.StatusOK)
	})
	got := confirmClusterVMUpdateOutcomes(context.Background(), member, []protocol.ManagedOutcome{{OperationID: outer.OperationID, Kind: "vm-create", ID: raw.ID, Status: "succeeded"}}, []protocol.StorageRegistration{repo})
	if got[0].Status != "succeeded" || member.State.Journal[outer.OperationID].Status != "succeeded" || attempts != 1 {
		t.Fatalf("confirmed create = %+v, journal = %s, attempts = %d", got[0], member.State.Journal[outer.OperationID].Status, attempts)
	}
}

func TestClusterVMCreateOutcomeConfirmsNormalizedNICsAndOmittedSettings(t *testing.T) {
	_, member, server, _ := cpuPeerPair(t)
	raw := manifestSpec(manifestVMA, member.State.ClusterID, member.State.HostID, "net-lan")
	raw.CPU.Nested = nil
	raw.Disks[0].Cache = ""
	raw.NICs = []protocol.VMNIC{{NetworkID: "net-lan", Model: "virtio"}}
	settled := raw
	protocol.KeepUnsentSettings(nil, &settled)
	normalized := settled
	normalized.NICs = []protocol.VMNIC{{ID: "33333333-3333-4333-8333-333333333333", NetworkID: "net-lan", Model: "virtio", MAC: "52:54:00:12:34:56"}}
	originalCmd := protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &settled, NormalizeNICs: true}
	normalizedCmd := protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &normalized, NormalizeNICs: true}
	data, err := json.Marshal(map[string]any{
		"command":          normalizedCmd,
		"original_command": originalCmd,
		"result":           protocol.Result{OperationID: "create-1", Status: "succeeded"},
		"stage":            "defined",
		"disks":            []string{filepath.Join(t.TempDir(), "disk.qcow2")},
		"targets":          []string{"vda"},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(member.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "create-1.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	engine := vmhost.NewManaged(dir)
	if req, ok := engine.JournaledRequest("create-1"); !ok || !reflect.DeepEqual(req, originalCmd) {
		t.Fatalf("journaled request = %+v, %t", req, ok)
	}
	repo := sharedClusterStorage()
	repo.ClusterID, repo.HostID = member.State.ClusterID, member.State.HostID
	writeAppliedClusterStorage(t, member, repo)
	bin := t.TempDir()
	domainXML := `<domain><uuid>` + raw.ID + `</uuid><os><nvram>/tmp/test-vars.fd</nvram></os><devices><interface type="network"><mac address="52:54:00:12:34:56"/><alias name="ua-nex-nic-33333333-3333-4333-8333-333333333333"/><address type="pci" domain="0x0000" bus="0x01" slot="0x00" function="0x0"/></interface></devices></domain>`
	script := "#!/bin/sh\ncase \" $* \" in\n*' list '*) echo '" + raw.ID + "';;\n*' domstate '*) echo 'shut off';;\n*' snapshot-list '*) :;;\n*' dominfo '*) echo 'Autostart: disable';;\n*' dumpxml '*) printf '%s\\n' '" + domainXML + "';;\n*) echo 'unexpected native command' >&2; exit 1;;\nesac\n"
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	outer := protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &raw, NormalizeNICs: true}
	member.State.Journal[outer.OperationID] = JournalEntry{Command: &outer, Status: "needs_attention", Error: "manifest receipt lost"}
	attempts := 0
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var inv clusterVMInventory
		if r.URL.Path != clusterVMPath+"inventory" || json.NewDecoder(r.Body).Decode(&inv) != nil || inv.RecoveryVMID != raw.ID {
			t.Errorf("wrong recovery confirmation request: %s, %+v", r.URL.Path, inv)
			w.WriteHeader(400)
			return
		}
		attempts++
		w.Header().Set(clusterVMRecoveryManifestHeader, raw.ID)
		w.WriteHeader(http.StatusOK)
	})
	got := confirmClusterVMUpdateOutcomes(context.Background(), member, []protocol.ManagedOutcome{{OperationID: outer.OperationID, Kind: "vm-create", ID: raw.ID, Status: "succeeded"}}, []protocol.StorageRegistration{repo})
	if got[0].Status != "succeeded" || member.State.Journal[outer.OperationID].Status != "succeeded" || attempts != 1 {
		t.Fatalf("confirmed normalized create = %+v, journal = %s, attempts = %d", got[0], member.State.Journal[outer.OperationID].Status, attempts)
	}
}
