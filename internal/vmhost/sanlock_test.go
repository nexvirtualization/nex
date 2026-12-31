// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestEnsureVMLeaseDefinitionSkipsUnconfiguredVM(t *testing.T) {
	log := filepath.Join(t.TempDir(), "virsh.log")
	t.Setenv("VMHOST_LOG", log)
	fakeCommand(t, "virsh", `echo "$3" >> "$VMHOST_LOG"; exit 1`)
	vm := protocol.VMCreateSpec{ID: "11111111-2222-4333-a444-555555555555"}
	if err := ensureVMLeaseDefinition(context.Background(), nil, vm); err != nil {
		t.Fatalf("ordinary VM needs no storage lease verification: %v", err)
	}
	if calls, err := os.ReadFile(log); err == nil {
		t.Fatalf("ordinary VM called virsh: %q", calls)
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

// A VM defined before its NFS repository's leases switched on has no <lease> and no resource
// file. Its next start must create the resource and add the lease, or it can never start again.
func TestStartAddsLeasesToAVMDefinedBeforeLeasesSwitchedOn(t *testing.T) {
	const cluster, repo = "cluster-1", "repo-1"
	root := t.TempDir()
	identity := protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/export", FilesystemID: "nfs4:1"}}
	storage := protocol.StorageRegistration{ID: repo, ClusterID: cluster, HostID: "host-1", Name: "nfs", Kind: protocol.StorageKindNFS, Path: root, Generation: 1,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export"}}, Identity: identity}
	js := []managedJournal{{Command: protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &storage}, Result: protocol.Result{OperationID: "storage-1", Status: "succeeded"}}}
	lockspace := protocol.ClusterStorageLeaseLockspaceName(cluster, repo)
	config := protocol.ClusterStorageLeaseConfig{
		Repositories:          []protocol.ClusterStorageLeaseRepository{{RepositoryID: repo, RepositoryGeneration: 1, RepositoryIdentity: identity, Lockspace: lockspace}},
		AuthorityRepositoryID: repo, IOTimeoutSeconds: 10, HostDeadSeconds: 60, FenceTimeoutSeconds: 120, PreparedGeneration: 3,
	}
	ctx := WithClusterStorageLeaseConfig(context.Background(), cluster, config, 1, []uint64{1, 2},
		[]SanlockJoinedRepository{{RepositoryID: repo, Lockspace: lockspace, HostID: 1, Generation: 1, HostState: "HOST_LIVE"}}, false)
	vm := protocol.VMCreateSpec{ID: "11111111-2222-4333-a444-555555555555", Disks: []protocol.VMDisk{{StorageID: repo, Name: "disk-0", SizeGiB: 1}}}

	var initialized []bool
	oldEnsure := ensureVMSanlockResource
	t.Cleanup(func() { ensureVMSanlockResource = oldEnsure })
	ensureVMSanlockResource = func(_ context.Context, cfg SanlockResourceConfig) error {
		initialized = append(initialized, cfg.Initialize && cfg.MasterAuthorized)
		return nil
	}
	// libvirt's persistent definition: no lease until one is attached to its configuration
	state := filepath.Join(t.TempDir(), "attached")
	t.Setenv("VMHOST_STATE", state)
	fakeCommand(t, "virsh", `shift 2 # -c qemu:///system
case "$1" in
dumpxml) printf '<domain type="kvm"><uuid>%s</uuid><devices>' "$2"; cat "$VMHOST_STATE" 2>/dev/null; printf '</devices></domain>';;
attach-device) [ "$4" = --config ] && cat "$3" >> "$VMHOST_STATE";;
*) exit 1;;
esac`)
	if err := ensureVMLeaseDefinition(ctx, js, vm); err != nil {
		t.Fatalf("start of a VM defined before the leases: %v", err)
	}
	if len(initialized) != 1 || !initialized[0] {
		t.Fatalf("the VM's lease resource was not created: %v", initialized)
	}
	domain, err := dumpManagedDomain(ctx, vm.ID, false)
	if err != nil || len(domain.Devices.Leases) != 1 || domain.Devices.Leases[0].Lockspace != lockspace {
		t.Fatalf("persistent definition leases = %+v, %v", domain.Devices.Leases, err)
	}
	// The next start finds the lease in place and only validates its resource.
	initialized = nil
	if err := ensureVMLeaseDefinition(ctx, js, vm); err != nil || len(initialized) != 1 || initialized[0] {
		t.Fatalf("second start: err %v, resource initialization %v", err, initialized)
	}
	// A crash or damage left the resource file blank: it holds no lease, so a start writes it again,
	// while a file holding anything is only validated.
	path := domain.Devices.Leases[0].Target.Path
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		file       []byte
		initialize bool
	}{{make([]byte, sanlockLeaseSize), true}, {[]byte{}, true}, {append([]byte("x"), make([]byte, sanlockLeaseSize-1)...), false}} {
		if err := os.WriteFile(path, test.file, 0600); err != nil {
			t.Fatal(err)
		}
		initialized = nil
		if err := ensureVMLeaseDefinition(ctx, js, vm); err != nil || len(initialized) != 1 || initialized[0] != test.initialize {
			t.Fatalf("start over a %d-byte file: err %v, resource initialization %v, want %v", len(test.file), err, initialized, test.initialize)
		}
	}
}

func TestDecodeSanlockHostStatusRequiresExactRecord(t *testing.T) {
	good := `{"host_id":103,"generation":1,"timestamp":17,"io_timeout":10,"host_state":"HOST_DEAD"}`
	status, err := decodeSanlockHostStatus([]byte(good), 103)
	if err != nil || status.HostState != sanlockHostDead || status.Generation != 1 {
		t.Fatalf("decode HOST_DEAD status = %+v, %v", status, err)
	}
	for _, state := range []string{"HOST_FREE", "HOST_FAIL"} {
		data := `{"host_id":103,"generation":1,"timestamp":17,"io_timeout":10,"host_state":"` + state + `"}`
		status, err := decodeSanlockHostStatus([]byte(data), 103)
		if err != nil || status.HostState == sanlockHostDead {
			t.Fatalf("decode %s status = %+v, %v", state, status, err)
		}
	}
	for name, raw := range map[string]string{
		"wrong host":      `{"host_id":102,"generation":1,"timestamp":17,"io_timeout":10,"host_state":"HOST_DEAD"}`,
		"zero generation": `{"host_id":103,"generation":0,"timestamp":17,"io_timeout":10,"host_state":"HOST_DEAD"}`,
		"zero timeout":    `{"host_id":103,"generation":1,"timestamp":17,"io_timeout":0,"host_state":"HOST_DEAD"}`,
		"unknown state":   `{"host_id":103,"generation":1,"timestamp":17,"io_timeout":10,"host_state":"HOST_GONE"}`,
		"unknown field":   `{"host_id":103,"generation":1,"timestamp":17,"io_timeout":10,"host_state":"HOST_DEAD","extra":1}`,
		"trailing record": good + `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeSanlockHostStatus([]byte(raw), 103); err == nil {
				t.Fatal("unsafe or ambiguous sanlock result accepted")
			}
		})
	}
}

func TestReadSanlockHostStatusRejectsUntrustedQueryBeforeExec(t *testing.T) {
	for name, lockspace := range map[string]string{
		"empty":     "",
		"too long":  strings.Repeat("a", 49),
		"control":   "cluster\x00repo",
		"non-ascii": "cluster-é",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadSanlockHostStatus(context.Background(), lockspace, 1); err == nil {
				t.Fatal("invalid lockspace was sent to sanlock")
			}
		})
	}
	if _, err := ReadSanlockHostStatus(context.Background(), "cluster-repo", 0); err == nil {
		t.Fatal("zero host ID was sent to sanlock")
	}
}

func TestLeaseAttachmentResumesExactPrefixAfterLostReply(t *testing.T) {
	vm := managedTestVM()
	vm.Disks = nil
	var js []managedJournal
	var joined []SanlockJoinedRepository
	config := protocol.ClusterStorageLeaseConfig{AuthorityRepositoryID: "repo-a", IOTimeoutSeconds: 10, HostDeadSeconds: 60, FenceTimeoutSeconds: 120, PreparedGeneration: 3}
	for _, id := range []string{"repo-a", "repo-b"} {
		identity := protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/" + id, FilesystemID: "nfs4:" + id}}
		storage := protocol.StorageRegistration{ID: id, ClusterID: vm.ClusterID, HostID: vm.HostID, Kind: protocol.StorageKindNFS, Path: t.TempDir(), Generation: 1,
			Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/" + id}}, Identity: identity}
		js = append(js, managedJournal{Command: protocol.Command{Kind: "storage-register", Storage: &storage}, Result: protocol.Result{Status: "succeeded"}})
		lockspace := protocol.ClusterStorageLeaseLockspaceName(vm.ClusterID, id)
		config.Repositories = append(config.Repositories, protocol.ClusterStorageLeaseRepository{RepositoryID: id, RepositoryGeneration: 1, RepositoryIdentity: identity, Lockspace: lockspace})
		joined = append(joined, SanlockJoinedRepository{RepositoryID: id, Lockspace: lockspace, HostID: 1, Generation: 1, HostState: "HOST_LIVE"})
		vm.Disks = append(vm.Disks, protocol.VMDisk{StorageID: id, Name: id, SizeGiB: 1})
	}
	ctx := WithClusterStorageLeaseConfig(context.Background(), vm.ClusterID, config, 1, []uint64{1, 2}, joined, false)
	setForTest(t, &ensureVMSanlockResource, func(context.Context, SanlockResourceConfig) error { return nil })
	leases, err := managedSanlockVMLeases(ctx, js, vm)
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(t.TempDir(), "leases")
	log := filepath.Join(t.TempDir(), "attached")
	t.Setenv("VMHOST_STATE", state)
	t.Setenv("VMHOST_LOG", log)
	fakeCommand(t, "virsh", `case "$3" in
dumpxml) printf '<domain type="kvm"><devices>'; cat "$VMHOST_STATE" 2>/dev/null; printf '</devices></domain>';;
attach-device) cat "$5" >> "$VMHOST_STATE"; echo attached >> "$VMHOST_LOG"; exit 1;;
*) exit 2;;
esac`)
	encodeLease := func(lease managedLease) []byte {
		t.Helper()
		data, err := xml.Marshal(struct {
			XMLName xml.Name `xml:"lease"`
			managedLease
		}{managedLease: lease})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	first := encodeLease(leases[0])
	if err := os.WriteFile(state, first, 0600); err != nil {
		t.Fatal(err)
	}
	if err := ensureVMLeaseDefinition(ctx, js, vm); err != nil {
		t.Fatal(err)
	}
	if got := readTestFile(t, log); strings.Count(got, "attached") != 1 {
		t.Fatalf("replayed an attached prefix: %q", got)
	}
	if err := ensureVMLeaseDefinition(ctx, js, vm); err != nil {
		t.Fatal(err)
	}
	if got := readTestFile(t, log); strings.Count(got, "attached") != 1 {
		t.Fatalf("replayed after lost successful reply: %q", got)
	}
	conflict := leases[0]
	conflict.Key = "conflicting-resource"
	for _, invalid := range [][]managedLease{{conflict}, {leases[1]}, {leases[1], leases[0]}, {leases[0], leases[0]}, {leases[0], leases[1], leases[1]}} {
		var bad []byte
		for _, lease := range invalid {
			bad = append(bad, encodeLease(lease)...)
		}
		if err := os.WriteFile(state, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if err := ensureVMLeaseDefinition(ctx, js, vm); err == nil {
			t.Fatalf("conflicting or non-prefix leases accepted: %+v", invalid)
		}
		if got := readTestFile(t, log); strings.Count(got, "attached") != 1 {
			t.Fatal("conflicting lease changed the persistent definition")
		}
	}
}

// A VM's resource file on NFS storage is named from the VM and repository only, so a
// cluster importing the storage finds the file the old cluster initialized for its lockspace.
// Only the import re-creates it for this cluster; a move or start within the cluster keeps
// refusing a file that names another lockspace, and a retried import is idempotent.
func TestStorageImportRecreatesTheLeaseFileAnotherClusterLeft(t *testing.T) {
	const cluster, repo, oldLockspace = "cluster-1", "repo-1", "old-cluster-lockspace"
	root := t.TempDir()
	identity := protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/export", FilesystemID: "nfs4:1"}}
	storage := protocol.StorageRegistration{ID: repo, ClusterID: cluster, HostID: "host-target", Name: "nfs", Kind: protocol.StorageKindNFS, Path: root, Generation: 1,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/vms"}}, Identity: identity}
	lockspace := protocol.ClusterStorageLeaseLockspaceName(cluster, repo)
	config := protocol.ClusterStorageLeaseConfig{
		Repositories:          []protocol.ClusterStorageLeaseRepository{{RepositoryID: repo, RepositoryGeneration: 1, RepositoryIdentity: identity, Lockspace: lockspace}},
		AuthorityRepositoryID: repo, IOTimeoutSeconds: 10, HostDeadSeconds: 60, FenceTimeoutSeconds: 120, PreparedGeneration: 3,
	}
	ctx := WithClusterStorageLeaseConfig(context.Background(), cluster, config, 1, []uint64{1, 2},
		[]SanlockJoinedRepository{{RepositoryID: repo, Lockspace: lockspace, HostID: 1, Generation: 1, HostState: "HOST_LIVE"}}, false)
	setForTest(t, &managedStorageReadyFn, func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		return storageAccess{}, nil
	})
	fakeCommand(t, "virsh", `case "$3" in define|autostart) ;; dominfo) echo 'Autostart: disable';; *) exit 2;; esac`)

	vm := managedTestVM()
	vm.NICs, vm.MediaID, vm.Boot.Firmware = nil, "", "bios"
	vm.ClusterID, vm.HostID, vm.Revision = cluster, "host-target", 1
	vm.Disks = []protocol.VMDisk{{StorageID: repo, Name: "system", SizeGiB: 20, Bus: "virtio", BootOrder: 2}}
	head := filepath.Join(root, vm.Folder, "system.qcow2")
	t.Setenv("VMHOST_CHAIN_JSON", `[{"filename":"`+head+`","format":"qcow2"}]`)
	fakeCommand(t, "qemu-img", `printf '%s\n' "$VMHOST_CHAIN_JSON"`)
	targets, media, drivers := managedTargets(vm)
	layout := MigrationLayout{Spec: vm, Disks: []string{head}, DiskChains: [][]string{{head}}, Targets: targets, MediaTarget: media, DriversTarget: drivers}

	// A fake sanlock: a resource file holds the name of the lockspace it was written for.
	failCreate := false
	created := 0
	setForTest(t, &ensureVMSanlockResource, func(_ context.Context, cfg SanlockResourceConfig) error {
		data, err := os.ReadFile(cfg.Path)
		if os.IsNotExist(err) && cfg.Initialize && cfg.MasterAuthorized {
			if failCreate {
				failCreate = false
				return errors.New("host crashed")
			}
			created++
			return os.WriteFile(cfg.Path, []byte(cfg.Lockspace), 0600)
		}
		if err != nil {
			return errors.New("sanlock resource file is missing or invalid")
		}
		if string(data) != cfg.Lockspace {
			return errSanlockResourceOtherLockspace
		}
		return nil
	})
	path, err := SanlockVMResourcePath(root, vm.ID, repo)
	if err != nil {
		t.Fatal(err)
	}
	other, err := SanlockVMResourcePath(root, "22222222-2222-4222-8222-222222222222", repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0770); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{path, other} {
		if err := os.WriteFile(file, []byte(oldLockspace), 0600); err != nil {
			t.Fatal(err)
		}
	}
	names := func(file string) string {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			return err.Error()
		}
		return string(data)
	}

	registered := storage
	registered.Identity, registered.Path = protocol.StorageIdentity{}, ""
	js := []managedJournal{{Command: protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &registered}, AppliedStorage: &storage, Result: protocol.Result{OperationID: "storage-1", Status: "succeeded"}}}
	e := migrationEngine(t)
	saveMigrationJournal(t, e, js[0])

	// Within the cluster the file is the fence: a move, an update or a start refuses it.
	if _, err := e.AdoptMigratedVM(ctx, "move-1", vm, layout, nil, nil); !errors.Is(err, errSanlockResourceOtherLockspace) || names(path) != oldLockspace {
		t.Fatalf("a move within the cluster: err %v, file names %q", err, names(path))
	}
	leases, err := managedSanlockVMLeases(ctx, js, vm)
	if err != nil {
		t.Fatal(err)
	}
	update := WithClusterStorageLeaseConfig(context.Background(), cluster, config, 1, []uint64{1, 2},
		[]SanlockJoinedRepository{{RepositoryID: repo, Lockspace: lockspace, HostID: 1, Generation: 1, HostState: "HOST_LIVE"}}, true)
	if err := ensureManagedSanlockVMResources(update, leases); !errors.Is(err, errSanlockResourceOtherLockspace) || names(path) != oldLockspace {
		t.Fatalf("an update within the cluster: err %v, file names %q", err, names(path))
	}

	// The import re-creates it; a crash after the old file is gone leaves the retry to create it.
	op := "storage-import-" + vm.ID + "-012345abcdef"
	failCreate = true
	if _, err := e.AdoptMigratedVM(ctx, op, vm, layout, nil, nil); err == nil {
		t.Fatal("the import survived the crash")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the crash left the old file: %v", err)
	}
	for range 2 {
		if _, err := e.AdoptMigratedVM(ctx, op, vm, layout, nil, nil); err != nil {
			t.Fatalf("import: %v", err)
		}
	}
	if names(path) != lockspace || created != 1 {
		t.Fatalf("after the import the file names %q, created %d times", names(path), created)
	}
	if names(other) != oldLockspace {
		t.Fatalf("another VM's file names %q", names(other))
	}
	// The imported VM's start finds its file in this cluster's lockspace.
	if err := ensureManagedSanlockVMResources(ctx, leases); err != nil {
		t.Fatalf("start after the import: %v", err)
	}

	// A VM arriving from another site has no file on this cluster's storage yet: an in-cluster
	// move refuses that, the cross-site import (marked by the agent) creates it.
	arrival := vm
	arrival.ID, arrival.Name = "33333333-3333-4333-8333-333333333333", "arrival"
	arrival.Folder = testVMFolder(arrival)
	head = filepath.Join(root, arrival.Folder, "system.qcow2")
	t.Setenv("VMHOST_CHAIN_JSON", `[{"filename":"`+head+`","format":"qcow2"}]`)
	layout = MigrationLayout{Spec: arrival, Disks: []string{head}, DiskChains: [][]string{{head}}, Targets: targets, MediaTarget: media, DriversTarget: drivers}
	arrivalPath, err := SanlockVMResourcePath(root, arrival.ID, repo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.AdoptMigratedVM(ctx, "move-2", arrival, layout, nil, nil); err == nil || !strings.Contains(err.Error(), "missing") || names(arrivalPath) != "open "+arrivalPath+": no such file or directory" {
		t.Fatalf("a move within the cluster without a lease file: err %v, file %q", err, names(arrivalPath))
	}
	if _, err := e.AdoptMigratedVM(WithImportedVMSanlockResources(ctx), "xs-0123456789abcdef01234567", arrival, layout, nil, nil); err != nil || names(arrivalPath) != lockspace {
		t.Fatalf("cross-site import: err %v, file names %q", err, names(arrivalPath))
	}
}

// sanlock lists a host that has just joined a lockspace with generation zero until its
// lockspace thread reads the host's delta lease. Reading it at once reported the join failed, so
// every fresh NFS lockspace failed the master's lease push and waited for a later one.
func TestJoinSanlockLockspaceWaitsForTheHostsFirstRead(t *testing.T) {
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("requires Linux Python")
	}
	module := `
import time
joined = 0
def read_lockspace(path, offset=0):
    raise RuntimeError("wrong magic")
def write_lockspace(name, path, offset=0, max_hosts=0, iotimeout=0, align=0, sector=0):
    pass
def inq_lockspace(name, host_id, path, offset=0, wait=False):
    return bool(joined)
def add_lockspace(name, host_id, path, offset=0, iotimeout=0, wait=False):
    global joined
    joined = time.monotonic()
def get_hosts(name, host_id):
    generation = 1 if time.monotonic() - joined > 0.4 else 0
    return [{"host_id": host_id, "generation": generation, "timestamp": 7843 * generation, "io_timeout": 10 * generation, "flags": HOST_LIVE}]
HOST_UNKNOWN, HOST_FREE, HOST_LIVE, HOST_FAIL, HOST_DEAD = 1, 2, 3, 4, 5
`
	modules := t.TempDir()
	if err := os.WriteFile(filepath.Join(modules, "sanlock.py"), []byte(module), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PYTHONPATH", modules)
	setForTest(t, &SanlockUserLookup, func(string) (*user.User, error) { return user.Current() })
	path := filepath.Join(t.TempDir(), ".nex-sanlock", "lockspace")
	status, err := EnsureSanlockLockspace(context.Background(), SanlockLockspaceConfig{
		Lockspace: "space", LeasePath: path, LocalHostID: 2, HostIDs: []uint64{1, 2, 4}, IsMaster: true, Initialize: true, IOTimeout: 10,
	})
	if err != nil || status.HostID != 2 || status.Generation != 1 || status.HostState != "HOST_LIVE" {
		t.Fatalf("fresh join = %+v, %v", status, err)
	}
}

// A join stopped by its caller (a request that timed out) leaves sanlock adding the
// host, which takes about 20 seconds. The next join asked sanlock to add it again, which sanlock
// refuses while the first add runs, so the master's lease push failed until a later probe tick.
func TestJoinSanlockLockspaceWaitsForAJoinInProgress(t *testing.T) {
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("requires Linux Python")
	}
	module := `
def read_lockspace(path, offset=0):
    return {"lockspace": b"space"}
def inq_lockspace(name, host_id, path, offset=0, wait=False):
    return True if wait else None
def add_lockspace(name, host_id, path, offset=0, iotimeout=0, wait=False):
    raise OSError(115, "Operation now in progress")
def get_hosts(name, host_id):
    return [{"host_id": host_id, "generation": 1, "timestamp": 7843, "io_timeout": 10, "flags": HOST_LIVE}]
HOST_UNKNOWN, HOST_FREE, HOST_LIVE, HOST_FAIL, HOST_DEAD = 1, 2, 3, 4, 5
`
	modules := t.TempDir()
	if err := os.WriteFile(filepath.Join(modules, "sanlock.py"), []byte(module), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PYTHONPATH", modules)
	setForTest(t, &SanlockUserLookup, func(string) (*user.User, error) { return user.Current() })
	dir := filepath.Join(t.TempDir(), ".nex-sanlock")
	path := filepath.Join(dir, "lockspace")
	if err := os.Mkdir(dir, 0770); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, sanlockLeaseSize), 0600); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Chmod(dir, 0770), os.Chmod(path, 0600)); err != nil {
		t.Fatal(err)
	}
	status, err := EnsureSanlockLockspace(context.Background(), SanlockLockspaceConfig{
		Lockspace: "space", LeasePath: path, LocalHostID: 2, HostIDs: []uint64{1, 2, 4}, IOTimeout: 10,
	})
	if err != nil || status.HostID != 2 || status.Generation != 1 || status.HostState != "HOST_LIVE" {
		t.Fatalf("join while an earlier one is in progress = %+v, %v", status, err)
	}
}

// A crash after Core made a VM's resource file, before sanlock wrote it, left a blank file that
// every later create refused, so the VM could never start. Only a blank file is written again,
// and only for a caller the master authorized (a create, an import or a start): a real resource,
// in this lockspace or another, is never overwritten.
func TestEnsureSanlockResourceWritesOnlyABlankFile(t *testing.T) {
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("requires Linux Python")
	}
	module := `
import json
def read_resource(path, offset=0, align=0, sector=0):
    with open(path, "rb") as f:
        data = f.read(4096).rstrip(b"\0")
    if not data:
        raise RuntimeError("no sanlock resource")
    r = json.loads(data)
    return {"lockspace": r["lockspace"].encode(), "resource": r["resource"].encode()}
def write_resource(lockspace, resource, disks, align=0, sector=0):
    with open(disks[0][0], "r+b") as f:
        f.write(json.dumps({"lockspace": lockspace.decode(), "resource": resource.decode()}).encode())
`
	modules := t.TempDir()
	if err := os.WriteFile(filepath.Join(modules, "sanlock.py"), []byte(module), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PYTHONPATH", modules)
	setForTest(t, &SanlockUserLookup, func(string) (*user.User, error) { return user.Current() })
	dir := filepath.Join(t.TempDir(), ".nex-sanlock")
	if err := os.Mkdir(dir, 0770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "vm-1")
	resource := SanlockResource{Lockspace: "space", Key: "nexvm-1", Path: path}
	written := func(lockspace, key string) []byte {
		data := make([]byte, sanlockLeaseSize)
		copy(data, `{"lockspace": "`+lockspace+`", "resource": "`+key+`"}`)
		return data
	}
	for name, test := range map[string]struct {
		file       []byte // nil: no file
		initialize bool
		ok         bool
		want       []byte
	}{
		"missing, created":              {nil, true, true, written("space", "nexvm-1")},
		"blank as Core sized it":        {make([]byte, sanlockLeaseSize), true, true, written("space", "nexvm-1")},
		"blank before it was sized":     {[]byte{}, true, true, written("space", "nexvm-1")},
		"blank, not at a start":         {make([]byte, sanlockLeaseSize), false, false, make([]byte, sanlockLeaseSize)},
		"written for this lockspace":    {written("space", "nexvm-1"), true, true, written("space", "nexvm-1")},
		"written for another lockspace": {written("other", "nexvm-1"), true, false, written("other", "nexvm-1")},
		"written for another key":       {written("space", "nexvm-2"), true, false, written("space", "nexvm-2")},
		"zeros, larger than Core makes": {make([]byte, sanlockLeaseSize+1), true, false, make([]byte, sanlockLeaseSize+1)},
	} {
		t.Run(name, func(t *testing.T) {
			_ = os.Remove(path)
			if test.file != nil {
				if err := os.WriteFile(path, test.file, 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := EnsureSanlockResource(context.Background(), SanlockResourceConfig{SanlockResource: resource, Initialize: test.initialize, MasterAuthorized: test.initialize})
			if (err == nil) != test.ok {
				t.Fatalf("EnsureSanlockResource = %v", err)
			}
			if errors.Is(err, errSanlockResourceOtherLockspace) != (name == "written for another lockspace") {
				t.Fatalf("reported as %v", err)
			}
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, test.want) {
				t.Fatalf("file holds %q, %v", bytes.TrimRight(got, "\x00"), err)
			}
		})
	}

	// An import re-creates the VM's file that names another lockspace, never one holding another key.
	imported := WithImportedVMSanlockResources(WithClusterStorageLeaseConfig(context.Background(), "cluster-1", protocol.ClusterStorageLeaseConfig{}, 1, nil, nil, false))
	leases := []managedLease{{Lockspace: "space", Key: "nexvm-1", Target: sanlockLeaseTarget{Path: path}}}
	for _, test := range []struct {
		file, want []byte
		ok         bool
	}{
		{written("other", "nexvm-1"), written("space", "nexvm-1"), true},
		{written("other", "nexvm-2"), written("other", "nexvm-2"), false},
		{written("space", "nexvm-2"), written("space", "nexvm-2"), false},
	} {
		if err := os.WriteFile(path, test.file, 0600); err != nil {
			t.Fatal(err)
		}
		err := ensureManagedSanlockVMResources(imported, leases)
		if got, readErr := os.ReadFile(path); (err == nil) != test.ok || readErr != nil || !bytes.Equal(got, test.want) {
			t.Fatalf("import over %q: %v, file holds %q", bytes.TrimRight(test.file, "\x00"), err, bytes.TrimRight(got, "\x00"))
		}
	}
}

// fakeSystemctlShow answers `systemctl show` as systemd 257 does: the asked-for properties in
// systemd's own order (MainPID, LoadState, ActiveState), whatever order they were asked in, as
// KEY=value lines or, with --value, bare values.
func fakeSystemctlShow(values map[string]string) func(context.Context, string, ...string) ([]byte, error) {
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "systemctl" || len(args) == 0 || args[0] != "show" {
			return nil, errors.New("unexpected command")
		}
		asked, bare := map[string]bool{}, false
		for _, arg := range args[1:] {
			if arg == "--value" {
				bare = true
			}
			if list, ok := strings.CutPrefix(arg, "--property="); ok {
				for _, property := range strings.Split(list, ",") {
					asked[property] = true
				}
			}
		}
		var out strings.Builder
		for _, property := range []string{"MainPID", "LoadState", "ActiveState"} {
			if !asked[property] {
				continue
			}
			if !bare {
				out.WriteString(property)
				out.WriteString("=")
			}
			out.WriteString(values[property])
			out.WriteString("\n")
		}
		return []byte(out.String()), nil
	}
}

// systemctl show prints properties in its own order, so reading them by position
// took "loaded" for the state and "active" for the process ID, and every wdmd, sanlock and
// authority-lease check failed on a real host.
func TestSystemdUnitReadsPropertiesInSystemdsOrder(t *testing.T) {
	previous := systemctlRun
	t.Cleanup(func() { systemctlRun = previous })
	systemctlRun = fakeSystemctlShow(map[string]string{"MainPID": "1826", "LoadState": "loaded", "ActiveState": "active"})
	state, pid, err := systemdUnit(context.Background(), "wdmd.service")
	if err != nil || state != "active" || pid != 1826 {
		t.Fatalf("systemdUnit = %q, %d, %v; want active, 1826", state, pid, err)
	}
	systemctlRun = fakeSystemctlShow(map[string]string{"MainPID": "0", "LoadState": "not-found", "ActiveState": "inactive"})
	if state, _, err := systemdUnit(context.Background(), "nex-storage-authority-x.service"); err != nil || state != "not-found" {
		t.Fatalf("missing unit = %q, %v; want not-found", state, err)
	}
}
