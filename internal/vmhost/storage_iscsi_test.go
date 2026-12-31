// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func iscsiNoSessionTestError(t *testing.T) error {
	t.Helper()
	err := exec.Command("sh", "-c", "exit 21").Run()
	if err == nil {
		t.Fatal("expected exit 21")
	}
	return err
}

func TestPrepareISCSIRejectsMismatchedIdentityBeforeCommands(t *testing.T) {
	old := nativeRun
	defer func() { nativeRun = old }()
	called := false
	nativeRun = func(context.Context, string, ...string) ([]byte, error) { called = true; return nil, nil }
	s := sharedLVMTestRegistration()
	s.Identity = protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: "iqn.elsewhere:vm", LUN: s.Source.ISCSI.LUN, WWID: s.Source.ISCSI.WWID, VolumeGroupUUID: testVolumeGroupUUID}}
	if _, err := prepareISCSI(context.Background(), s); err == nil || called {
		t.Fatalf("prepareISCSI() err=%v called=%v; want validation failure before commands", err, called)
	}
}

func TestISCSIRefusesUnmanagedNodeAndSession(t *testing.T) {
	oldRun, oldRoot, oldOwner := nativeRun, iscsiNodeRoot, iscsiOwnerRoot
	t.Cleanup(func() { nativeRun, iscsiNodeRoot, iscsiOwnerRoot = oldRun, oldRoot, oldOwner })
	iscsiNodeRoot, iscsiOwnerRoot = t.TempDir(), t.TempDir()
	v := &protocol.ISCSIStorageSource{Portal: "storage.example:3260", TargetIQN: "iqn.2026-01.example:vm"}
	path := iscsiNodePath(v)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("node.startup = manual\n"), 0600); err != nil {
		t.Fatal(err)
	}
	nativeRun = func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("unmanaged node ran a command")
		return nil, nil
	}
	if _, err := configureISCSINode(context.Background(), v); err == nil {
		t.Fatal("accepted unmanaged node")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "iscsiadm" && len(args) > 1 && args[1] == "session" {
			return []byte("Target: " + v.TargetIQN + "\nCurrent Portal: storage.example:3260,1\n"), nil
		}
		return nil, nil
	}
	if _, err := configureISCSINode(context.Background(), v); !errors.Is(err, ErrISCSIUnmanagedSession) {
		t.Fatalf("configureISCSINode() error = %v, want unmanaged session", err)
	}
}

// Persistent SendTargets discovery leaves a record at <portal>,<tpgt>/default.
// open-iscsi's --op new would overwrite it instead of creating <portal>, and
// rollback could then delete the operator's record.
func TestISCSIRefusesADiscoveredNodeRecordOfTheSamePortal(t *testing.T) {
	oldRun, oldRoot, oldOwner := nativeRun, iscsiNodeRoot, iscsiOwnerRoot
	t.Cleanup(func() { nativeRun, iscsiNodeRoot, iscsiOwnerRoot = oldRun, oldRoot, oldOwner })
	iscsiNodeRoot, iscsiOwnerRoot = t.TempDir(), t.TempDir()
	v := &protocol.ISCSIStorageSource{Portal: "storage.example", TargetIQN: "iqn.2026-01.example:vm"}
	discovered := filepath.Join(iscsiNodeRoot, v.TargetIQN, "storage.example,3260,1", "default")
	if err := os.MkdirAll(filepath.Dir(discovered), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(discovered, []byte("node.tpgt = 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "iscsiadm" && len(args) > 1 && args[1] == "session" {
			return nil, iscsiNoSessionTestError(t)
		}
		if name == "iscsiadm" && args[len(args)-1] == "new" {
			// open-iscsi: "using tpgt 1 from existing record", rewriting it.
			return nil, os.WriteFile(discovered, []byte("node.tpgt = 1\nnode.startup = manual\n"), 0600)
		}
		return nil, nil
	}
	_, err := configureISCSINode(context.Background(), v)
	if err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("configureISCSINode() error = %v, want a refusal of the discovered record", err)
	}
	if got, _ := os.ReadFile(discovered); string(got) != "node.tpgt = 1\n" {
		t.Fatalf("the discovered record was changed: %q", got)
	}
}

// Clustered repositories on one SAN share its node record, and open-iscsi rewrites that record without Core's marker. A second LUN
// of a node Core already owns through the first LUN's owner record must be accepted; a node with no Core owner stays refused.
func TestISCSINodeOwnedByAnotherLUNOfTheSameTargetIsReused(t *testing.T) {
	oldRun, oldRoot, oldOwner := nativeRun, iscsiNodeRoot, iscsiOwnerRoot
	t.Cleanup(func() { nativeRun, iscsiNodeRoot, iscsiOwnerRoot = oldRun, oldRoot, oldOwner })
	iscsiNodeRoot, iscsiOwnerRoot = t.TempDir(), t.TempDir()
	first := &protocol.ISCSIStorageSource{Portal: "storage.example:3260", TargetIQN: "iqn.2026-01.example:vm", WWID: "3600508b400105e210000900000490000", LUN: 1}
	second := *first
	second.WWID, second.LUN = "3600508b400105e210000900000490001", 2
	elsewhere := second
	elsewhere.TargetIQN = "iqn.2026-01.example:other"
	for _, v := range []*protocol.ISCSIStorageSource{first, &elsewhere} {
		path := iscsiNodePath(v)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("node.startup = automatic\nnode.session.auth.authmethod = None\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	nativeRun = func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("an owned node needing no change ran a command")
		return nil, nil
	}
	ctx := context.Background()
	if _, err := configureISCSINode(ctx, &second); err == nil {
		t.Fatal("accepted a node that no LUN of Core owns")
	}
	if err := writeNexISCSIOwner(ctx, first); err != nil {
		t.Fatal(err)
	}
	if _, err := configureISCSINode(ctx, &second); err != nil {
		t.Fatalf("second LUN of an owned node refused: %v", err)
	}
	if _, err := configureISCSINode(ctx, &elsewhere); err == nil {
		t.Fatal("ownership of one target's node extended to another target")
	}
}

func TestConfigureISCSINodeActiveNoAuthAbsentOrNoneIsNoop(t *testing.T) {
	oldRun, oldRoot, oldCredentials, oldOwner := nativeRun, iscsiNodeRoot, storageCredentialRoot, iscsiOwnerRoot
	t.Cleanup(func() {
		nativeRun, iscsiNodeRoot, storageCredentialRoot, iscsiOwnerRoot = oldRun, oldRoot, oldCredentials, oldOwner
	})
	root := t.TempDir()
	iscsiNodeRoot, storageCredentialRoot, iscsiOwnerRoot = filepath.Join(root, "nodes"), filepath.Join(root, "credentials"), filepath.Join(root, "owners")
	for _, tc := range []struct{ name, auth string }{{"absent", ""}, {"none", "node.session.auth.authmethod = None\n"}} {
		t.Run(tc.name, func(t *testing.T) {
			v := &protocol.ISCSIStorageSource{Portal: "storage.example:3260", TargetIQN: "iqn.2026-01.example:" + tc.name, WWID: "3600508b400105e210000900000490000"}
			path := iscsiNodePath(v)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			original := []byte("node.startup = manual\n" + tc.auth)
			if err := os.WriteFile(path, original, 0600); err != nil {
				t.Fatal(err)
			}
			ctx := context.WithValue(context.Background(), storageOwnerRootKey{}, iscsiOwnerRoot)
			if err := writeNexISCSIOwner(ctx, v); err != nil {
				t.Fatal(err)
			}
			nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "iscsiadm" && len(args) > 1 && args[1] == "session" {
					return []byte("Target: " + v.TargetIQN + "\nCurrent Portal: storage.example:3260,1\n"), nil
				}
				return nil, nil
			}
			if change, err := configureISCSINode(ctx, v); err != nil || change.nodeCreated {
				t.Fatalf("active no-auth %s was not a no-op: change=%+v err=%v", tc.name, change, err)
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != string(original) {
				t.Fatalf("active no-auth %s was rewritten: %q, %v", tc.name, got, err)
			}
		})
	}
}

func TestNexISCSIOwnerSurvivesNodeRewrite(t *testing.T) {
	oldRoot := iscsiNodeRoot
	t.Cleanup(func() { iscsiNodeRoot = oldRoot })
	iscsiNodeRoot = t.TempDir()
	v := &protocol.ISCSIStorageSource{Portal: "storage.example:3260", TargetIQN: "iqn.2026-01.example:vm", WWID: "3600508b400105e210000900000490000", LUN: 4}
	if err := os.MkdirAll(filepath.Dir(iscsiNodePath(v)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(iscsiNodePath(v), []byte("node.startup = automatic\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeNexISCSIOwner(context.Background(), v); err != nil {
		t.Fatal(err)
	}
	if !nexISCSINode(context.Background(), v) {
		t.Fatal("sidecar ownership was not recognized after node rewrite")
	}
}

func TestISCSIConfigureAcceptsScopedOwnerAfterNodeRewrite(t *testing.T) {
	oldRun, oldRoot, oldOwner := nativeRun, iscsiNodeRoot, iscsiOwnerRoot
	t.Cleanup(func() { nativeRun, iscsiNodeRoot, iscsiOwnerRoot = oldRun, oldRoot, oldOwner })
	root := t.TempDir()
	iscsiNodeRoot, iscsiOwnerRoot = filepath.Join(root, "nodes"), filepath.Join(root, "owners")
	v := &protocol.ISCSIStorageSource{Portal: "storage.example:3260", TargetIQN: "iqn.2026-01.example:vm", WWID: "3600508b400105e210000900000490000", LUN: 4}
	if err := os.MkdirAll(filepath.Dir(iscsiNodePath(v)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(iscsiNodePath(v), []byte("node.startup = automatic\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeNexISCSIOwner(context.Background(), v); err != nil {
		t.Fatal(err)
	}
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "iscsiadm" && len(args) > 1 && args[1] == "session" {
			return []byte("Target: " + v.TargetIQN + " (non-flash)\nCurrent Portal: storage.example:3260,1\n"), nil
		}
		return nil, nil
	}
	if _, err := configureISCSINode(allowStorageRemount(context.Background()), v); err != nil {
		t.Fatalf("scoped owner did not authorize rewritten node: %v", err)
	}
}

func TestISCSISessionListedMatchesOnlyExactTargetAndPortal(t *testing.T) {
	v := &protocol.ISCSIStorageSource{Portal: "storage.example:3260", TargetIQN: "iqn.2026-01.example:vm"}
	out := []byte("Target: iqn.2026-01.example:other (non-flash)\nCurrent Portal: storage.example:3260,9\n\nTarget: iqn.2026-01.example:vm (non-flash)\nCurrent Portal: storage.example:3260,9\n")
	if !iscsiSessionListed(out, v) {
		t.Fatal("exact session was not recognized")
	}
	if iscsiSessionListed([]byte("Target: iqn.2026-01.example:vm (flash)\nCurrent Portal: other.example:3260,1\n"), v) {
		t.Fatal("different portal was accepted as an active session")
	}
	actual := []byte("Target: iqn.2026-09.test.nex:lab (non-flash)\n  Current Portal: 127.0.0.1:3260,1\n")
	if !iscsiSessionListed(actual, &protocol.ISCSIStorageSource{TargetIQN: "iqn.2026-09.test.nex:lab", Portal: "127.0.0.1:3260"}) {
		t.Fatal("actual Debian host:port,tpgt session was not recognized")
	}
}

func TestISCSISessionPortalStrictGrammar(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"127.0.0.1:3260,1", "127.0.0.1:3260"},
		{"host:1,0", "host:1"},
		{"host:65535,65535", "host:65535"},
		{"[2001:db8::1]:3260,1", "[2001:db8::1]:3260"},
		{"host:3260,,1", ""},
		{"host:3260,nope", ""},
		{"host:0,1", ""},
		{"host:65536,1", ""},
		{"host:nope,1", ""},
	} {
		if got := iscsiSessionPortal(tc.raw); got != tc.want {
			t.Errorf("iscsiSessionPortal(%q)=%q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestISCSISessionExistsErrorRequiresExit15(t *testing.T) {
	err := exec.Command("sh", "-c", "exit 15").Run()
	if !iscsiSessionExistsError(err) {
		t.Fatalf("exit 15 was not recognized: %v", err)
	}
	err = exec.Command("sh", "-c", "exit 1").Run()
	if iscsiSessionExistsError(err) {
		t.Fatalf("non-15 exit was accepted: %v", err)
	}
	if iscsiSessionExistsError(errors.New("iscsiadm failed: exit status 15")) {
		t.Fatal("untyped error text was accepted as a session-exists result")
	}
}

func TestISCSINoActiveSessionsErrorRequiresTypedExit21(t *testing.T) {
	err := exec.Command("sh", "-c", "exit 21").Run()
	if !iscsiNoActiveSessionsError(err) {
		t.Fatalf("exit 21 not recognized: %v", err)
	}
	err = exec.Command("sh", "-c", "exit 1").Run()
	if iscsiNoActiveSessionsError(err) {
		t.Fatalf("non-21 accepted: %v", err)
	}
	if iscsiNoActiveSessionsError(errors.New("No active sessions")) {
		t.Fatal("untyped text accepted")
	}
}

func TestDetachISCSICleansOwnerAfterNodeDeleteCrash(t *testing.T) {
	oldRun, oldMount, oldNode, oldOwner, oldUnits := nativeRun, storageMountRoot, iscsiNodeRoot, iscsiOwnerRoot, storageUnitRoot
	t.Cleanup(func() {
		nativeRun, storageMountRoot, iscsiNodeRoot, iscsiOwnerRoot, storageUnitRoot = oldRun, oldMount, oldNode, oldOwner, oldUnits
	})
	root := t.TempDir()
	storageMountRoot, iscsiNodeRoot, iscsiOwnerRoot, storageUnitRoot = filepath.Join(root, "m"), filepath.Join(root, "n"), filepath.Join(root, "o"), filepath.Join(root, "u")
	s := sharedLVMTestRegistration()
	v := s.Source.ISCSI
	if err := writeNexISCSIOwner(context.Background(), v); err != nil {
		t.Fatal(err)
	}
	owner := iscsiOwnerPath(context.Background(), v)
	var bad bool
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "lvmlockctl" {
			return []byte(""), nil
		}
		if name == "iscsiadm" {
			bad = true
		}
		if name == "findmnt" {
			return []byte(storageMountRoot + " /dev/root\n"), nil
		}
		return nil, nil
	}
	if err := detachISCSI(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if bad {
		t.Fatal("crash replay mutated absent node")
	}
	if _, err := os.Stat(owner); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owner remained: %v", err)
	}
}

func TestStorageDetachAtUsesCustomEngineOwnerRoot(t *testing.T) {
	oldRun, oldMount, oldNodeRoot, oldUnits := nativeRun, storageMountRoot, iscsiNodeRoot, storageUnitRoot
	t.Cleanup(func() {
		nativeRun, storageMountRoot, iscsiNodeRoot, storageUnitRoot = oldRun, oldMount, oldNodeRoot, oldUnits
	})
	root := t.TempDir()
	storageMountRoot, iscsiNodeRoot, storageUnitRoot = filepath.Join(root, "mounts"), filepath.Join(root, "nodes"), filepath.Join(root, "units")
	credentialRoot := filepath.Join(root, "custom-engine", "storage-credentials")
	s := sharedLVMTestRegistration()
	v := s.Source.ISCSI
	ctx := context.WithValue(context.Background(), storageOwnerRootKey{}, filepath.Join(filepath.Dir(credentialRoot), "iscsi-owners"))
	if err := writeNexISCSIOwner(ctx, v); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(iscsiNodePath(v)), 0700); err != nil {
		t.Fatal(err)
	}
	// Model iscsiadm canonicalizing its node file and dropping the Nex marker.
	if err := os.WriteFile(iscsiNodePath(v), []byte("node.startup = automatic\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var deleted bool
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "lvmlockctl" {
			return []byte(""), nil
		}
		if name == "findmnt" {
			return []byte(storageMountRoot + " /dev/root\n"), nil
		}
		if name == "iscsiadm" && len(args) > 0 && args[len(args)-1] == "delete" {
			deleted = true
		}
		return nil, nil
	}
	if err := storageDetachAt(context.Background(), s, credentialRoot); err != nil {
		t.Fatal(err)
	}
	if !deleted {
		t.Fatal("custom-root owner was not used to clean the rewritten node")
	}
	if _, err := os.Stat(iscsiOwnerPath(ctx, v)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owner record remained after detach: %v", err)
	}
}

func TestManagedStoragePrepareRollsBackCapacityRefusal(t *testing.T) {
	oldRun, oldPrepare, oldReady, oldMount, oldNodeRoot, oldUnits := nativeRun, storagePrepareAtFn, managedStorageReadyFn, storageMountRoot, iscsiNodeRoot, storageUnitRoot
	t.Cleanup(func() {
		nativeRun, storagePrepareAtFn, managedStorageReadyFn = oldRun, oldPrepare, oldReady
		storageMountRoot, iscsiNodeRoot, storageUnitRoot = oldMount, oldNodeRoot, oldUnits
	})
	root := t.TempDir()
	engineRoot := filepath.Join(root, "engine")
	storageMountRoot = filepath.Join(root, "mounts")
	iscsiNodeRoot = filepath.Join(root, "nodes")
	storageUnitRoot = filepath.Join(root, "units")
	credentialRoot := filepath.Join(engineRoot, credentialDirectory)
	ownerRoot := filepath.Join(engineRoot, "iscsi-owners")
	if err := os.MkdirAll(credentialRoot, 0700); err != nil {
		t.Fatal(err)
	}
	v := &protocol.ISCSIStorageSource{
		Portal: "storage.example:3260", TargetIQN: "iqn.2026-01.example:undersized",
		WWID: "3600508b400105e210000900000490099", LUN: 7,
		Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: testVolumeGroup,
	}
	s := protocol.StorageRegistration{
		ID: "undersized", Kind: protocol.StorageKindISCSI, Path: sharedLVMPath(v),
		Source: protocol.StorageSource{ISCSI: v},
		Identity: protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{
			TargetIQN: v.TargetIQN, LUN: v.LUN, WWID: v.WWID, VolumeGroupUUID: testVolumeGroupUUID,
		}},
	}
	if err := os.MkdirAll(filepath.Dir(iscsiNodePath(v)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(iscsiNodePath(v), []byte("node.startup = automatic\n"+nexISCSINodeMarker), 0600); err != nil {
		t.Fatal(err)
	}
	ownerCtx := context.WithValue(context.Background(), storageOwnerRootKey{}, ownerRoot)
	if err := os.MkdirAll(filepath.Dir(iscsiOwnerPath(ownerCtx, v)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(iscsiOwnerPath(ownerCtx, v), []byte(iscsiOwnerRecord(v)), 0600); err != nil {
		t.Fatal(err)
	}
	storagePrepareAtFn = func(_ context.Context, got protocol.StorageRegistration, gotRoot string) (storageAccess, error) {
		if got.ID != s.ID || gotRoot != credentialRoot {
			t.Fatalf("prepare used unexpected args: %#v %q", got, gotRoot)
		}
		return storageAccess{Path: s.Path, Observed: s.Identity, Health: "healthy", Available: 1 << 20}, nil
	}
	managedStorageReadyFn = func(_ context.Context, got protocol.StorageRegistration, required uint64) (storageAccess, error) {
		if got.Path != s.Path || required != 1<<30 {
			t.Fatalf("ready used unexpected args: %#v %d", got, required)
		}
		return storageAccess{}, errors.New("insufficient free storage including reserve")
	}
	var calls [][]string
	sessionActive := true
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{name}, args...))
		switch name {
		case "findmnt":
			return []byte(storageMountRoot + " /dev/root\n"), nil
		case "iscsiadm":
			if len(args) > 1 && args[1] == "session" {
				if !sessionActive {
					return nil, iscsiNoSessionTestError(t)
				}
				return []byte("Target: " + v.TargetIQN + "\nCurrent Portal: storage.example:3260,1\n"), nil
			}
			if len(args) > 0 && args[len(args)-1] == "--logout" {
				sessionActive = false
			}
			if len(args) > 0 && args[len(args)-1] == "delete" {
				_ = os.Remove(iscsiNodePath(v))
			}
			return nil, nil
		default:
			return nil, nil
		}
	}

	e := &ManagedEngine{stateDir: filepath.Join(engineRoot, JournalDir)}
	_, err := e.managedStoragePrepare(context.Background(), s, 1<<30)
	if err == nil || !strings.Contains(err.Error(), "insufficient free storage including reserve") {
		t.Fatalf("managedStoragePrepare() = %v, want capacity refusal", err)
	}
	if errors.Is(err, ErrStorageRollbackUncertain) {
		t.Fatalf("capacity refusal reported uncertain rollback: %v", err)
	}
	joined := ""
	for _, call := range calls {
		joined += strings.Join(call, " ") + "\n"
	}
	for _, want := range []string{
		"lvmlockctl --info --dump",
		"node.startup -v manual",
		"--logout",
		"--op delete",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("capacity refusal omitted cleanup %q:\n%s", want, joined)
		}
	}
	if _, err := os.Stat(iscsiNodePath(v)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("iSCSI node remained after capacity refusal: %v", err)
	}
	if _, err := os.Stat(iscsiOwnerPath(ownerCtx, v)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("iSCSI owner remained after capacity refusal: %v", err)
	}
}

func TestManagedStoragePrepareReportsUncertainCapacityCleanup(t *testing.T) {
	oldPrepare, oldReady, oldDetachRun := storagePrepareAtFn, managedStorageReadyFn, nativeRun
	t.Cleanup(func() {
		storagePrepareAtFn, managedStorageReadyFn, nativeRun = oldPrepare, oldReady, oldDetachRun
	})
	root := t.TempDir()
	engineRoot := filepath.Join(root, "engine")
	if err := os.MkdirAll(filepath.Join(engineRoot, credentialDirectory), 0700); err != nil {
		t.Fatal(err)
	}
	v := &protocol.ISCSIStorageSource{
		Portal: "storage.example:3260", TargetIQN: "iqn.2026-01.example:cleanup-fail",
		WWID: "3600508b400105e210000900000490088", LUN: 3,
		Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: testVolumeGroup,
	}
	s := protocol.StorageRegistration{
		ID: "cleanup-fail", Kind: protocol.StorageKindISCSI, Path: sharedLVMPath(v),
		Source:   protocol.StorageSource{ISCSI: v},
		Identity: protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: v.TargetIQN, LUN: v.LUN, WWID: v.WWID, VolumeGroupUUID: testVolumeGroupUUID}},
	}
	storagePrepareAtFn = func(context.Context, protocol.StorageRegistration, string) (storageAccess, error) {
		return storageAccess{Path: s.Path, Observed: s.Identity}, nil
	}
	managedStorageReadyFn = func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		return storageAccess{}, errors.New("insufficient free storage including reserve")
	}
	nativeRun = func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("detach failed")
	}
	_, err := (&ManagedEngine{stateDir: filepath.Join(engineRoot, JournalDir)}).managedStoragePrepare(context.Background(), s, 1<<30)
	if !errors.Is(err, ErrStorageRollbackUncertain) || !strings.Contains(err.Error(), "insufficient free storage including reserve") {
		t.Fatalf("managedStoragePrepare() = %v, want joined capacity and uncertain cleanup", err)
	}
}

func TestPrepareISCSIRollbackRemovesEngineOwnerReceipt(t *testing.T) {
	oldRun, oldMount, oldNodeRoot, oldUnits := nativeRun, storageMountRoot, iscsiNodeRoot, storageUnitRoot
	t.Cleanup(func() {
		nativeRun, storageMountRoot, iscsiNodeRoot, storageUnitRoot = oldRun, oldMount, oldNodeRoot, oldUnits
	})
	root := t.TempDir()
	storageMountRoot = filepath.Join(root, "mounts")
	iscsiNodeRoot = filepath.Join(root, "nodes")
	storageUnitRoot = filepath.Join(root, "units")
	ownerRoot := filepath.Join(root, "engine", "iscsi-owners")
	v := &protocol.ISCSIStorageSource{
		Portal: "storage.example:3260", TargetIQN: "iqn.2026-01.example:owner-rollback",
		WWID: "3600508b400105e210000900000490077", LUN: 4,
		Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: testVolumeGroup,
	}
	s := protocol.StorageRegistration{ID: "owner-rollback", Kind: protocol.StorageKindISCSI, Source: protocol.StorageSource{ISCSI: v}}
	ctx := context.WithValue(context.Background(), storageOwnerRootKey{}, ownerRoot)
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "iscsiadm" && len(args) > 1 && args[1] == "session" {
			return nil, iscsiNoSessionTestError(t)
		}
		if name == "iscsiadm" && len(args) > 7 && args[6] == "--op" && args[7] == "new" {
			path := iscsiNodePath(v)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				return nil, err
			}
			return nil, os.WriteFile(path, []byte("node.startup = manual\n"+nexISCSINodeMarker), 0600)
		}
		if name == "iscsiadm" && args[len(args)-1] == "--login" {
			return nil, errors.New("login refused")
		}
		if name == "iscsiadm" && len(args) > 0 && args[len(args)-1] == "delete" {
			_ = os.Remove(iscsiNodePath(v))
		}
		return nil, nil
	}
	if _, err := prepareISCSI(ctx, s); err == nil || !strings.Contains(err.Error(), "login refused") {
		t.Fatalf("prepareISCSI() = %v, want login refusal", err)
	}
	if _, err := os.Stat(iscsiNodePath(v)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("node remained after prepare rollback: %v", err)
	}
	if _, err := os.Stat(iscsiOwnerPath(ctx, v)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("engine owner receipt remained after prepare rollback: %v", err)
	}
}

func TestStrictISCSISessionAcceptsOnlyOneExactSession(t *testing.T) {
	const portal = "storage.example:3260"
	const target = "iqn.2026-09.example:shared"
	fixtureAt := func(observedPortal, sid, observedTarget, connection, session, daemon string) []byte {
		// Captured Debian 13 `iscsiadm -m session -P 1` structure. It has
		// no `tcp: [SID]` header; the transport and SID are fields below.
		return []byte("Target: " + observedTarget + " (non-flash)\n" +
			"\tCurrent Portal: " + observedPortal + ",1\n" +
			"\tPersistent Portal: " + observedPortal + ",1\n" +
			"\t\t**********\n\t\tInterface:\n\t\t**********\n" +
			"\t\tIface Transport: tcp\n\t\tSID: " + sid + "\n" +
			"\tiSCSI Connection State: " + connection + "\n" +
			"\tiSCSI Session State: " + session + "\n" +
			"\tInternal iscsid Session State: " + daemon + "\n")
	}
	fixture := func(sid, observedTarget, connection, session, daemon string) []byte {
		return fixtureAt(portal, sid, observedTarget, connection, session, daemon)
	}
	if err := strictISCSISession(fixture("7", target, "LOGGED IN", "LOGGED_IN", "NO CHANGE"), portal, target); err != nil {
		t.Fatalf("strictISCSISession() = %v", err)
	}
	// A separate portal is a distinct transport identity; its good record must not poison the selected one.
	if err := strictISCSISession(append(fixture("7", target, "LOGGED IN", "LOGGED_IN", "NO CHANGE"), fixtureAt("other.example:3260", "8", target, "LOGGED IN", "LOGGED_IN", "NO CHANGE")...), portal, target); err != nil {
		t.Fatalf("well-formed distinct alternate portal = %v", err)
	}
	for _, tc := range []struct {
		name string
		out  []byte
	}{
		{"missing", nil},
		{"wrong-target", fixture("7", "iqn.2026-09.example:other", "LOGGED IN", "LOGGED_IN", "NO CHANGE")},
		{"unknown", fixture("7", target, "Unknown", "LOGGED_IN", "NO CHANGE")},
		{"recovering", fixture("7", target, "LOGGED IN", "LOGGED_IN", "REOPEN")},
		{"missing-session-state", fixture("7", target, "LOGGED IN", "", "NO CHANGE")},
		{"wrong-persistent-portal", []byte(strings.Replace(string(fixture("7", target, "LOGGED IN", "LOGGED_IN", "NO CHANGE")), "Persistent Portal: storage.example:3260,1", "Persistent Portal: other.example:3260,1", 1))},
		{"non-tcp", []byte(strings.Replace(string(fixture("7", target, "LOGGED IN", "LOGGED_IN", "NO CHANGE")), "Iface Transport: tcp", "Iface Transport: iser", 1))},
		{"malformed-sid", fixture("x", target, "LOGGED IN", "LOGGED_IN", "NO CHANGE")},
		{"duplicate", append(fixture("7", target, "LOGGED IN", "LOGGED_IN", "NO CHANGE"), fixture("8", target, "LOGGED IN", "LOGGED_IN", "NO CHANGE")...)},
		{"duplicate-field", append(fixture("7", target, "LOGGED IN", "LOGGED_IN", "NO CHANGE"), []byte("\tSID: 7\n")...)},
		{"incomplete-alternate", append(fixture("7", target, "LOGGED IN", "LOGGED_IN", "NO CHANGE"), []byte("Target: "+target+" (non-flash)\n\tCurrent Portal: other.example:3260,1\n")...)},
		{"duplicate-sid-alternate", append(fixture("7", target, "LOGGED IN", "LOGGED_IN", "NO CHANGE"), fixtureAt("other.example:3260", "7", target, "LOGGED IN", "LOGGED_IN", "NO CHANGE")...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := strictISCSISession(tc.out, portal, target); err == nil {
				t.Fatal("accepted unsafe iSCSI session output")
			}
		})
	}
}

func TestISCSINodeRefusesCHAPWithoutChangingOwnedConfiguration(t *testing.T) {
	setForTest(t, &iscsiNodeRoot, t.TempDir())
	setForTest(t, &iscsiOwnerRoot, t.TempDir())
	setForTest(t, &nativeRun, func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("credential-bearing owned node reached native work")
		return nil, nil
	})
	v := sharedLVMTestRegistration().Source.ISCSI
	path := iscsiNodePath(v)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	for _, auth := range []string{
		"node.session.auth.authmethod = CHAP\n",
		"node.session.auth.username = operator\n",
		"node.session.auth.password = fixture-secret\n",
		"node.session.auth.username_in = target\n",
		"node.session.auth.password_in = fixture-secret\n",
	} {
		original := nexISCSINodeMarker + auth
		if err := os.WriteFile(path, []byte(original), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := configureISCSINode(context.Background(), v); err == nil {
			t.Fatalf("credential-bearing node accepted: %s", auth)
		}
		body, err := os.ReadFile(path)
		if err != nil || string(body) != original {
			t.Fatalf("credential-bearing node changed: %q, %v", body, err)
		}
	}
}
