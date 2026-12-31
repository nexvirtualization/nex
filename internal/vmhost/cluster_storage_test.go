// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestPrepareClusterStorageRefusesLocalZFSAndISCSISecondaryWriter(t *testing.T) {
	for _, kind := range []string{protocol.StorageKindLocal, protocol.StorageKindZFS, protocol.StorageKindISCSI} {
		s := protocol.StorageRegistration{ID: "repo-1", Kind: kind}
		if _, err := PrepareClusterStorage(context.Background(), t.TempDir(), s); err == nil {
			t.Fatalf("%s secondary writer accepted", kind)
		}
	}
}

func TestPrepareClusterStorageRunsQEMUProofForNFSAndSMB(t *testing.T) {
	oldNative, oldPrepare := nativeRun, prepareClusterStorageAt
	t.Cleanup(func() {
		nativeRun, prepareClusterStorageAt = oldNative, oldPrepare
	})
	path := t.TempDir()
	proofs := 0
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "runuser" && len(args) > 5 && args[3] == "test" && args[4] == "-x" {
			proofs++
		}
		if name == "id" {
			return []byte(strconv.Itoa(os.Getuid())), nil
		}
		return nil, nil
	}
	prepareClusterStorageAt = func(context.Context, protocol.StorageRegistration, string) (storageAccess, error) {
		return storageAccess{Path: path, Health: "healthy"}, nil
	}
	for _, tc := range []struct {
		name string
		s    protocol.StorageRegistration
	}{
		{name: "nfs", s: protocol.StorageRegistration{ID: "repo-1", Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/vms"}}}},
		{name: "smb", s: protocol.StorageRegistration{ID: "repo-1", Kind: protocol.StorageKindSMB, Source: protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: "files.example.test", Share: "vms"}}}},
	} {
		proofs = 0
		if _, err := PrepareClusterStorage(context.Background(), t.TempDir(), tc.s); err != nil {
			t.Fatalf("%s preparation = %v", tc.name, err)
		}
		if proofs != 1 {
			t.Fatalf("%s QEMU proofs = %d, want 1", tc.name, proofs)
		}
	}
}

func TestExpectedPeerIdentityFailsBeforeSuccessfulRegistration(t *testing.T) {
	oldPrepare, oldReady, oldRun := storagePrepareAtFn, managedStorageReadyFn, nativeRun
	t.Cleanup(func() { storagePrepareAtFn, managedStorageReadyFn, nativeRun = oldPrepare, oldReady, oldRun })
	path := t.TempDir()
	storagePrepareAtFn = func(context.Context, protocol.StorageRegistration, string) (storageAccess, error) {
		return storageAccess{Path: path, Observed: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "other.example.test", Export: "/export"}}}, nil
	}
	managedStorageReadyFn = func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		return storageAccess{Path: path}, nil
	}
	nativeRun = func(context.Context, string, ...string) ([]byte, error) { return nil, nil }
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export"}}}
	result, err := e.Execute(WithExpectedStorageIdentity(context.Background(), protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/export"}}), protocol.Command{OperationID: "register-1", Kind: "storage-register", Storage: &storage}, nil)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "not the one the cluster master sees") {
		t.Fatalf("identity mismatch = %+v, %v", result, err)
	}
	applied, _ := e.Applied(context.Background())
	if len(applied.Storage) != 0 {
		t.Fatalf("mismatched identity was journaled as storage: %#v", applied.Storage)
	}
}

func TestExpectedPeerGenerationIsPreservedOnInitialMemberImport(t *testing.T) {
	oldPrepare, oldReady := storagePrepareAtFn, managedStorageReadyFn
	t.Cleanup(func() { storagePrepareAtFn, managedStorageReadyFn = oldPrepare, oldReady })
	path := t.TempDir()
	identity := protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/export"}}
	storagePrepareAtFn = func(context.Context, protocol.StorageRegistration, string) (storageAccess, error) {
		return storageAccess{Path: path, Observed: identity, Health: "healthy", Available: 2 << 30}, nil
	}
	managedStorageReadyFn = func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		return storageAccess{Path: path, Observed: identity, Health: "healthy", Available: 2 << 30}, nil
	}
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "member-1", Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export"}}}
	result, err := e.Execute(WithClusterStorageExpectation(context.Background(), identity, 7), protocol.Command{OperationID: "memberimport7", Kind: "storage-register", Storage: &storage}, nil)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("import = %+v, %v", result, err)
	}
	applied, _ := e.Applied(context.Background())
	if len(applied.Storage) != 1 || applied.Storage[0].Generation != 7 {
		t.Fatalf("generation was not retained: %#v", applied.Storage)
	}
}

// A share the cluster detached and then imported again keeps its repository ID. A
// member's registration of the first generation still reserved that ID after its detach, so
// every member refused the import's generation with "another task is already using this item".
func TestMemberAppliesARepositoryImportedAgainAfterItsDetach(t *testing.T) {
	path := t.TempDir()
	identity := protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/export"}}
	access := storageAccess{Path: path, Observed: identity, Health: "healthy", Available: 2 << 30}
	setForTest(t, &storagePrepareAtFn, func(context.Context, protocol.StorageRegistration, string) (storageAccess, error) { return access, nil })
	setForTest(t, &managedStorageReadyFn, func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) { return access, nil })
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "member-1", Name: "shared", Generation: 1, Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export"}}}
	apply := func(operation string, generation uint64) protocol.Result {
		t.Helper()
		storage.Generation = generation
		result, err := e.Execute(WithClusterStorageExpectation(context.Background(), identity, generation), protocol.Command{OperationID: operation, Kind: "storage-register", Storage: &storage}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if result := apply("apply-1", 1); result.Status != "succeeded" {
		t.Fatalf("first apply = %+v", result)
	}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "detach-1", Kind: "storage-detach",
		StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: "repo-1", ClusterID: "cluster-1", HostID: "member-1", ExpectedGeneration: 1}},
		Result: protocol.Result{OperationID: "detach-1", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	// The detach's own generation is not a new registration of the repository.
	if result := apply("apply-2", 2); result.Status != "failed" || !strings.Contains(result.Error, "another task is already using this item") {
		t.Fatalf("apply at the detach's generation = %+v", result)
	}
	// A failed apply of one generation does not hold the ID against the next.
	if result := apply("apply-3", 3); result.Status != "succeeded" {
		t.Fatalf("apply of the imported repository = %+v", result)
	}
	applied, _ := e.AppliedStorage()
	if len(applied) != 1 || applied[0].ID != "repo-1" || applied[0].Generation != 3 || applied[0].Tombstone {
		t.Fatalf("imported repository projection = %+v", applied)
	}
	if result := apply("apply-3-again", 3); result.Status != "failed" || !strings.Contains(result.Error, "another task is already using this item") {
		t.Fatalf("a second registration of a registered repository = %+v", result)
	}
}

func TestExpectedSMBMarkerIdentityIgnoresReconnectFilesystemDiagnostic(t *testing.T) {
	expected := protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{Server: "files.example.test", Share: "vms", MarkerID: "0123456789abcdef0123456789abcdef", FilesystemID: "master-diagnostic"}}
	actual := protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{Server: "files.example.test", Share: "vms", MarkerID: "0123456789abcdef0123456789abcdef", FilesystemID: "member-diagnostic"}}
	if !StorageIdentityMatchesExpected(expected, actual) {
		t.Fatal("same SMB marker rejected after reconnect")
	}
	actual.SMB.MarkerID = "fedcba9876543210fedcba9876543210"
	if StorageIdentityMatchesExpected(expected, actual) {
		t.Fatal("different SMB marker accepted")
	}
}

func TestClusterSMBCredentialUsesMemberScopedRegistrationRequest(t *testing.T) {
	state := t.TempDir()
	receipt, err := SaveClusterStorageCredential(state, "cluster-1", "member-1", "repo-1", 3, protocol.StorageCredentials{Username: "operator", Secret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if err = bindCredentialReceipt(state, receipt, "repo-1", "cluster-1", "member-1", "master-registration-3"); err == nil {
		t.Fatal("member credential accepted a master registration request ID")
	}
	if err = bindCredentialReceipt(state, receipt, "repo-1", "cluster-1", "member-1", ClusterStorageCredentialRequestID("repo-1", 3)); err != nil {
		t.Fatalf("member-scoped receipt did not bind: %v", err)
	}
}

// Ejection retires the SMB credential receipt. Its tombstone must not block
// delivery when a member rejoins and requests the same generation.
func TestClusterSMBCredentialIsDeliveredAgainAfterDetach(t *testing.T) {
	state := t.TempDir()
	credentials := protocol.StorageCredentials{Username: "operator", Secret: "secret"}
	first, err := SaveClusterStorageCredential(state, "cluster-1", "member-1", "repo-1", 3, credentials)
	if err != nil {
		t.Fatal(err)
	}
	detached := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "member-1", Generation: 3, CredentialReceipt: first, CredentialRequestID: ClusterStorageCredentialRequestID("repo-1", 3)}
	if err = releaseStorageCredential(state, detached); err != nil {
		t.Fatal(err)
	}
	again, err := SaveClusterStorageCredential(state, "cluster-1", "member-1", "repo-1", 3, credentials)
	if err != nil {
		t.Fatalf("rejoined member could not take the master's password: %v", err)
	}
	if got, err := ClusterStorageCredential(state, again); err != nil || got != credentials {
		t.Fatalf("redelivered credential = %#v, %v", got, err)
	}
	if again == first {
		t.Fatal("retired receipt was revived instead of replaced")
	}
	if replayed, err := SaveClusterStorageCredential(state, "cluster-1", "member-1", "repo-1", 3, credentials); err != nil || replayed != again {
		t.Fatalf("next pass = %q, %v; want the same receipt", replayed, err)
	}
}

func TestClusterSMBCredentialPreservesDomain(t *testing.T) {
	state := t.TempDir()
	want := protocol.StorageCredentials{Username: "operator", Secret: "secret", Domain: "example-domain"}
	receipt, err := SaveClusterStorageCredential(state, "cluster-1", "member-1", "repo-1", 3, want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ClusterStorageCredential(state, receipt)
	if err != nil || got != want {
		t.Fatalf("cluster SMB credential = %#v, %v", got, err)
	}
	mount, err := os.ReadFile(filepath.Join(state, credentialDirectory, receipt))
	if err != nil || !strings.Contains(string(mount), "domain=example-domain\n") || !strings.Contains(string(mount), "username=operator\n") {
		t.Fatalf("mount credential %q: %v", mount, err)
	}
}

// The local repository a host registers for itself holds VM disks as well as ISO images, so
// its default name must not present it as ISO media. That name is a durable cluster-master
// record: a changed default may only name a host registering this path for the first time. An existing
// registration, whatever it is called, is never renamed, duplicated or re-registered, and a
// fresh Controller re-adopts it under the name the host stored.
func TestDefaultLocalStorageNameIsAccurateAndNeverRenamesAnExistingRegistration(t *testing.T) {
	ctx := context.Background()
	nics := []protocol.NIC{{Name: "nex0", Kind: "physical", Master: "nexbr0"}, {Name: "nexbr0", Kind: "bridge"}}
	// The property, not a chosen wording: the name must not present the repository as ISO media.
	if strings.Contains(strings.ToLower(DefaultStorageName), "iso") || strings.TrimSpace(DefaultStorageName) == "" {
		t.Fatalf("default local repository name %q names ISO media, although the repository holds VM disks too", DefaultStorageName)
	}
	registrations := func(e *ManagedEngine) []protocol.StorageRegistration {
		t.Helper()
		var out []protocol.StorageRegistration
		for _, j := range journalsOf(t, e) {
			if j.Command.Storage != nil {
				out = append(out, *j.Command.Storage)
			}
		}
		return out
	}
	prev := DefaultStoragePath
	t.Cleanup(func() { DefaultStoragePath = prev })
	DefaultStoragePath = filepath.Join(t.TempDir(), "images")
	if err := os.MkdirAll(DefaultStoragePath, 0755); err != nil {
		t.Fatal(err)
	}
	fresh := NewManaged(filepath.Join(t.TempDir(), "state"))
	if err := fresh.RegisterDefaults(ctx, "cluster-1", "host-1", nics); err != nil {
		t.Fatal(err)
	}
	if got := registrations(fresh); len(got) != 1 || got[0].Name != DefaultStorageName || got[0].Path != DefaultStoragePath {
		t.Fatalf("fresh host default storage: %+v", got)
	}
	for _, existing := range []string{"ISO", "Operator's own name"} {
		t.Run(existing, func(t *testing.T) {
			e := startEngine(t)
			s := protocol.StorageRegistration{ID: "existing-store", ClusterID: "cluster-1", HostID: "host-1", Name: existing, Path: DefaultStoragePath}
			j := managedJournal{Command: protocol.Command{OperationID: "existing-op", Kind: "storage-register", Storage: &s}, Result: protocol.Result{OperationID: "existing-op", Status: "succeeded"}}
			if err := e.save(j); err != nil {
				t.Fatal(err)
			}
			// An upgraded Core calls this on every uplink change, not only at first connection.
			for i := 0; i < 2; i++ {
				if err := e.RegisterDefaults(ctx, "cluster-1", "host-1", nics); err != nil {
					t.Fatal(err)
				}
			}
			got := registrations(e)
			if len(got) != 1 || got[0].ID != s.ID || got[0].Name != existing || got[0].Path != DefaultStoragePath {
				t.Fatalf("existing registration changed: %+v", got)
			}
			// A fresh Controller adopts the host's stored record, not the new default.
			applied, _ := e.Applied(ctx)
			if len(applied.Storage) != 1 || applied.Storage[0].ID != s.ID || applied.Storage[0].Name != existing {
				t.Fatalf("adoption reported %+v", applied.Storage)
			}
		})
	}
}
