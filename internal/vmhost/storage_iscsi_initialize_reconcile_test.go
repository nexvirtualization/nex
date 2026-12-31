// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A failed retry cannot prove that an earlier initialization released its session,
// even when the first LUN write had not begun.
func TestSharedLVMReconcileKeepsTheInitializationFailure(t *testing.T) {
	for _, started := range []bool{false, true} {
		stage := "validating"
		if started {
			stage = "initializing"
		}
		t.Run(stage, func(t *testing.T) {
			e := NewManaged(filepath.Join(t.TempDir(), "managed"))
			wwid := "3600508b400105e210000900000490000"
			command := protocol.Command{OperationID: "initialize-1", Kind: "storage-register",
				Storage:               &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "SAN", Kind: protocol.StorageKindISCSI, Source: protocol.StorageSource{ISCSI: sharedInitializationSource(wwid)}},
				StorageInitialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + wwid}}
			prepares := 0
			setForTest(t, &storagePrepareAtFn, func(ctx context.Context, _ protocol.StorageRegistration, _ string) (storageAccess, error) {
				prepares++
				if prepares == 1 {
					if started {
						if err := ctx.Value(iscsiInitializeKey{}).(iscsiInitialization).Started(); err != nil {
							t.Fatal(err)
						}
					}
					return storageAccess{}, errors.Join(ErrStorageRollbackUncertain, errors.New("native preparation interrupted"))
				}
				return storageAccess{}, errors.New("storage runtime unavailable")
			})
			result, err := e.Execute(context.Background(), command, nil)
			if err != nil || result.Status != "needs_attention" {
				t.Fatalf("initialization = %+v, %v", result, err)
			}
			for pass := range 3 {
				j, err := e.readJournal(command.OperationID + ".json")
				if err != nil {
					t.Fatal(err)
				}
				j.Result.ObservedAt = time.Now().Add(-2 * time.Minute)
				if err := e.save(j); err != nil {
					t.Fatal(err)
				}
				if err := NewManaged(e.stateDir).ReconcileStorage(context.Background()); err != nil {
					t.Fatal(err)
				}
				j, err = e.readJournal(command.OperationID + ".json")
				if err != nil || j.Result.Status != "needs_attention" || j.Stage != stage {
					t.Fatalf("pass %d lost the unresolved reservation: %+v, %v", pass, j, err)
				}
				if !strings.Contains(j.Result.Error, "native preparation interrupted") || strings.Count(j.Result.Error, "storage runtime unavailable") != 1 {
					t.Fatalf("pass %d lost the original failure or duplicated the retry error: %q", pass, j.Result.Error)
				}
			}
		})
	}
}

// An operator can leave an uncertain initialization once Core proves the LUN
// carries nothing it recorded; the operation then stays failed and is never replayed.
func TestSharedLVMInitializationCanBeAbandonedOnceProvenFree(t *testing.T) {
	oldPrepare := storagePrepareAtFn
	t.Cleanup(func() { storagePrepareAtFn = oldPrepare })
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	wwid := "3600508b400105e210000900000490000"
	command := func(operation string) protocol.Command {
		return protocol.Command{OperationID: operation, Kind: "storage-register",
			Storage:               &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "SAN", Kind: protocol.StorageKindISCSI, Source: protocol.StorageSource{ISCSI: sharedInitializationSource(wwid)}},
			StorageInitialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + wwid}}
	}
	prepares := 0
	storagePrepareAtFn = func(ctx context.Context, _ protocol.StorageRegistration, _ string) (storageAccess, error) {
		prepares++
		if initialization, ok := ctx.Value(iscsiInitializeKey{}).(iscsiInitialization); ok {
			if err := initialization.Started(); err != nil {
				t.Fatal(err)
			}
		}
		return storageAccess{}, errors.New("signature wipe interrupted")
	}
	if result, err := e.Execute(context.Background(), command("initialize-1"), nil); err != nil || result.Status != "needs_attention" {
		t.Fatalf("format failure = %+v, %v", result, err)
	}
	js, err := e.journals()
	if err != nil || len(js) != 1 || js[0].AppliedStorage == nil {
		t.Fatalf("journal = %+v, %v", js, err)
	}
	_, lun := initializationFixture(t)
	setForTest(t, &initializeISCSIHolders, func(string) ([]os.DirEntry, error) { return nil, nil })
	carried := ""
	setForTest(t, &nativeRun, func(_ context.Context, name string, _ ...string) ([]byte, error) {
		switch name {
		case "iscsiadm":
			return []byte(initializationSession), nil
		case "lsblk":
			disk := lun
			disk.UUID = carried
			return json.Marshal(map[string]any{"blockdevices": []initializationBlock{disk}})
		}
		t.Fatalf("the proof must only read: %s", name)
		return nil, nil
	})
	carried = initializationUUID(js[0].AppliedStorage.Source.ISCSI)
	if err := e.AbandonISCSIInitialization(context.Background(), "initialize-1"); err == nil {
		t.Fatal("abandoned while the LUN carries the recorded identity")
	}
	if result, _ := e.Execute(context.Background(), command("initialize-1"), nil); result.Status != "needs_attention" {
		t.Fatalf("a refused abandon changed the operation: %+v", result)
	}
	carried = ""
	if err := e.AbandonISCSIInitialization(context.Background(), "never-requested"); err == nil {
		t.Fatal("abandoned an unknown operation")
	}
	for attempt := range 2 { // a retry after success is a success
		if err := e.AbandonISCSIInitialization(context.Background(), "initialize-1"); err != nil {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
	}
	before := prepares
	result, err := e.Execute(context.Background(), command("initialize-1"), nil)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "signature wipe interrupted") || prepares != before {
		t.Fatalf("replay of the abandoned request = %+v, %v (prepares %d, was %d)", result, err, prepares, before)
	}
	// The released LUN is not blocked by the abandoned journal; a new request reaches preparation.
	if result, _ = e.Execute(context.Background(), command("initialize-2"), nil); !strings.Contains(result.Error, "signature wipe interrupted") || prepares != before+1 {
		t.Fatalf("a new request was blocked by the abandoned one: %+v", result)
	}
}

func TestAbandonInitializationRetriesOwnedSessionCleanupAfterRestart(t *testing.T) {
	for _, failure := range []string{"logout", "delete", "preparation-logout", "pending-after-crash"} {
		t.Run(failure, func(t *testing.T) {
			setForTest(t, &iscsiNodeRoot, t.TempDir())
			setForTest(t, &iscsiOwnerRoot, t.TempDir())
			e := NewManaged(filepath.Join(t.TempDir(), "managed"))
			if err := os.MkdirAll(e.stateDir, 0700); err != nil {
				t.Fatal(err)
			}
			wwid := "3600508b400105e210000900000490000"
			command := protocol.Command{OperationID: "initialize-1", Kind: "storage-register",
				Storage: &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "SAN", Kind: protocol.StorageKindISCSI,
					Source: protocol.StorageSource{ISCSI: sharedInitializationSource(wwid)}},
				StorageInitialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + wwid}}
			setForTest(t, &storagePrepareAtFn, func(ctx context.Context, _ protocol.StorageRegistration, _ string) (storageAccess, error) {
				initialization := ctx.Value(iscsiInitializeKey{}).(iscsiInitialization)
				if err := initialization.Started(); err != nil {
					t.Fatal(err)
				}
				return storageAccess{}, errors.New("signature wipe interrupted")
			})
			if result, err := e.Execute(context.Background(), command, nil); err != nil || result.Status != "needs_attention" {
				t.Fatalf("initialize = %+v, %v", result, err)
			}
			js, err := e.journals()
			if err != nil || len(js) != 1 {
				t.Fatalf("journals = %+v, %v", js, err)
			}
			s := *js[0].AppliedStorage
			ownerCtx, err := storageContextAt(context.Background(), filepath.Join(filepath.Dir(e.stateDir), credentialDirectory))
			if err != nil {
				t.Fatal(err)
			}
			_, lun := initializationFixture(t)
			setForTest(t, &initializeISCSIHolders, func(string) ([]os.DirEntry, error) { return nil, nil })
			loggedIn, failCleanup, proofs := false, true, 0
			node := iscsiNodePath(s.Source.ISCSI)
			setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
				call := strings.Join(args, " ")
				switch {
				case name == "iscsiadm" && strings.Contains(call, "-m session"):
					if !loggedIn {
						return nil, iscsiNoSessionTestError(t)
					}
					return []byte(initializationSession), nil
				case name == "iscsiadm" && strings.HasSuffix(call, "--op new"):
					if err := os.MkdirAll(filepath.Dir(node), 0700); err != nil {
						return nil, err
					}
					return nil, os.WriteFile(node, []byte("node.startup = manual\n"), 0600)
				case name == "iscsiadm" && strings.HasSuffix(call, "--login"):
					loggedIn = true
				case name == "iscsiadm" && strings.HasSuffix(call, "--logout"):
					if failCleanup && failure != "delete" {
						return nil, errors.New("logout interrupted")
					}
					loggedIn = false
				case name == "iscsiadm" && strings.HasSuffix(call, "--op delete"):
					if failCleanup && failure == "delete" {
						return nil, errors.New("node deletion interrupted")
					}
					return nil, os.Remove(node)
				case name == "lsblk":
					proofs++
					return json.Marshal(map[string]any{"blockdevices": []initializationBlock{lun}})
				}
				return nil, nil
			})
			if failure == "preparation-logout" {
				if err := os.MkdirAll(filepath.Dir(node), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(node, []byte(nexISCSINodeMarker+"node.startup = automatic\n"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := writeNexISCSIOwner(ownerCtx, s.Source.ISCSI); err != nil {
					t.Fatal(err)
				}
				loggedIn = true
				if err := rollbackISCSI(ownerCtx, s, true, true); err == nil || !nexISCSIOwner(ownerCtx, s.Source.ISCSI) {
					t.Fatalf("failed preparation rollback must retain durable cleanup ownership: %v", err)
				}
				if _, err := os.Stat(node); err != nil {
					t.Fatalf("failed preparation rollback deleted its node: %v", err)
				}
			}
			if err := e.AbandonISCSIInitialization(context.Background(), command.OperationID); err == nil {
				t.Fatal("abandon succeeded with temporary state still owned")
			}
			js, err = e.journals()
			if err != nil || js[0].Stage == "abandoned" || !nexISCSIOwner(ownerCtx, s.Source.ISCSI) {
				t.Fatalf("failed cleanup lost durable reservation: %+v, %v", js, err)
			}
			if failure == "pending-after-crash" {
				js[0].Result.Status = "pending"
				if err := e.save(js[0]); err != nil {
					t.Fatal(err)
				}
			}
			failCleanup = false
			e = NewManaged(e.stateDir)
			if err := e.AbandonISCSIInitialization(context.Background(), command.OperationID); err != nil {
				t.Fatalf("retry after restart: %v", err)
			}
			js, err = e.journals()
			_, nodeErr := os.Stat(node)
			if err != nil || js[0].Stage != "abandoned" || loggedIn || !errors.Is(nodeErr, os.ErrNotExist) || nexISCSIOwner(ownerCtx, s.Source.ISCSI) || proofs < 2 {
				t.Fatalf("retry left temporary state: journals=%+v err=%v session=%v node=%v proofs=%d", js, err, loggedIn, nodeErr, proofs)
			}
		})
	}
}

func TestPrewriteInitializationAbandonAfterRestart(t *testing.T) {
	for _, scenario := range []string{"owned session", "other LUN owner", "foreign LUN", "mounted LUN", "unexpected recorded PV"} {
		t.Run(scenario, func(t *testing.T) {
			setForTest(t, &iscsiNodeRoot, t.TempDir())
			setForTest(t, &iscsiOwnerRoot, t.TempDir())
			e := NewManaged(filepath.Join(t.TempDir(), "managed"))
			if err := os.MkdirAll(e.stateDir, 0700); err != nil {
				t.Fatal(err)
			}
			wwid := "3600508b400105e210000900000490000"
			command := protocol.Command{OperationID: "initialize-prewrite", Kind: "storage-register",
				Storage: &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "SAN", Kind: protocol.StorageKindISCSI,
					Source: protocol.StorageSource{ISCSI: sharedInitializationSource(wwid)}},
				StorageInitialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + wwid}}
			journalPath := filepath.Join(e.stateDir, command.OperationID+".json")
			var interrupted []byte
			var prepared protocol.StorageRegistration
			setForTest(t, &storagePrepareAtFn, func(_ context.Context, s protocol.StorageRegistration, _ string) (storageAccess, error) {
				prepared = s
				var err error
				interrupted, err = os.ReadFile(journalPath)
				if err != nil {
					t.Fatal(err)
				}
				return storageAccess{}, errors.New("preparation stopped before writes")
			})
			if result, err := e.Execute(context.Background(), command, nil); err != nil || result.Status != "failed" {
				t.Fatalf("pre-write preparation = %+v, %v", result, err)
			}
			// Restore the last durable record before preparation: Core died without a result.
			if err := os.WriteFile(journalPath, interrupted, 0600); err != nil {
				t.Fatal(err)
			}
			e = NewManaged(e.stateDir)
			state, _ := e.Applied(context.Background())
			if len(state.StorageInitializations) != 1 {
				t.Fatalf("restart lost the interrupted initialization: %+v", state)
			}
			pending := state.StorageInitializations[0]
			if pending.OperationID != command.OperationID || pending.Status != "needs_attention" || pending.Stage != "validating" ||
				pending.Source.ISCSI.VolumeGroup != prepared.Source.ISCSI.VolumeGroup || pending.Valid() != nil {
				t.Fatalf("replacement Controller cannot use the pre-write observation: %+v", pending)
			}
			ownerCtx, err := storageContextAt(context.Background(), filepath.Join(filepath.Dir(e.stateDir), credentialDirectory))
			if err != nil {
				t.Fatal(err)
			}
			source := prepared.Source.ISCSI
			node := iscsiNodePath(source)
			if err := os.MkdirAll(filepath.Dir(node), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(node, []byte(nexISCSINodeMarker), 0600); err != nil {
				t.Fatal(err)
			}
			if err := writeNexISCSIOwner(ownerCtx, source); err != nil {
				t.Fatal(err)
			}
			other := *source
			other.LUN++
			other.WWID += "1"
			if scenario == "other LUN owner" {
				if err := writeNexISCSIOwner(ownerCtx, &other); err != nil {
					t.Fatal(err)
				}
			}
			_, lun := initializationFixture(t)
			switch scenario {
			case "foreign LUN":
				lun.WWN = "another-lun"
			case "mounted LUN":
				lun.Mountpoints = []string{"/mnt/in-use"}
			case "unexpected recorded PV":
				lun.FSType, lun.UUID = "LVM2_member", initializationUUID(source)
			}
			setForTest(t, &initializeISCSIHolders, func(string) ([]os.DirEntry, error) { return nil, nil })
			loggedIn := true
			setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
				call := strings.Join(args, " ")
				switch {
				case name == "iscsiadm" && strings.Contains(call, "-m session"):
					if !loggedIn {
						return nil, iscsiNoSessionTestError(t)
					}
					return []byte(initializationSession), nil
				case name == "iscsiadm" && strings.HasSuffix(call, "--logout"):
					loggedIn = false
					return nil, nil
				case name == "iscsiadm" && strings.HasSuffix(call, "--op delete"):
					return nil, os.Remove(node)
				case name == "lsblk":
					return json.Marshal(map[string]any{"blockdevices": []initializationBlock{lun}})
				case name == "lvmlockctl":
					return nil, nil
				}
				t.Fatalf("pre-write abandonment must not write a LUN or change an unrelated session: %s %v", name, args)
				return nil, nil
			})
			abandonErr := e.AbandonISCSIInitialization(context.Background(), pending.OperationID)
			refused := scenario == "foreign LUN" || scenario == "mounted LUN" || scenario == "unexpected recorded PV"
			if (abandonErr != nil) != refused {
				t.Fatalf("abandonment %s: %v", scenario, abandonErr)
			}
			state, _ = NewManaged(e.stateDir).Applied(context.Background())
			if refused {
				if len(state.StorageInitializations) != 1 || state.StorageInitializations[0].Stage != "validating" ||
					state.StorageInitializations[0].Status != "needs_attention" {
					t.Fatalf("unsafe LUN refusal lost its reservation: %+v", state)
				}
				if _, nodeErr := os.Stat(node); !loggedIn || nodeErr != nil || !nexISCSIOwner(ownerCtx, source) {
					t.Fatalf("refused pre-write proof disturbed its active session: session=%v node=%v", loggedIn, nodeErr)
				}
				// Repair access/use without changing the journal, then retry its proof.
				_, lun = initializationFixture(t)
				if err := e.AbandonISCSIInitialization(context.Background(), pending.OperationID); err != nil {
					t.Fatalf("abandonment after correcting the blocker: %v", err)
				}
				state, _ = NewManaged(e.stateDir).Applied(context.Background())
			}
			if len(state.StorageInitializations) != 0 || len(state.Outcomes) != 1 || state.Outcomes[0].Status != "failed" {
				t.Fatalf("abandonment did not settle durable pre-write intent: %+v", state)
			}
			if nexISCSIOwner(ownerCtx, source) {
				t.Fatal("abandonment retained its own session ownership")
			}
			_, nodeErr := os.Stat(node)
			if scenario == "other LUN owner" {
				if !loggedIn || nodeErr != nil || !nexISCSIOwner(ownerCtx, &other) {
					t.Fatalf("abandonment disturbed another LUN owner: session=%v node=%v", loggedIn, nodeErr)
				}
			} else if loggedIn || !errors.Is(nodeErr, os.ErrNotExist) {
				t.Fatalf("abandonment retained its owned session or node: session=%v node=%v", loggedIn, nodeErr)
			}
			setForTest(t, &storagePrepareAtFn, func(context.Context, protocol.StorageRegistration, string) (storageAccess, error) {
				t.Fatal("abandoned request reached preparation again")
				return storageAccess{}, nil
			})
			if result, err := e.Execute(context.Background(), command, nil); err != nil || result.Status != "failed" {
				t.Fatalf("abandoned request replay = %+v, %v", result, err)
			}
		})
	}
}

func TestISCSIInitializationRejectsInvalidTargetsBeforeEffects(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		valid        bool
	}{
		{"223 bytes", "iqn." + strings.Repeat("a", 219), true},
		{"224 bytes", "iqn." + strings.Repeat("a", 220), false},
		{"control", "iqn.test:\vtarget", false},
		{"delete", "iqn.test:\x7ftarget", false},
		{"unicode", "iqn.test:tárget", false},
		{"slash", "iqn.test:/target", false},
		{"backslash", "iqn.test:\\target", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := NewManaged(filepath.Join(t.TempDir(), "managed"))
			source := sharedInitializationSource("3600508b400105e210000900000490000")
			source.TargetIQN = tc.target
			command := protocol.Command{OperationID: "initialize-1", Kind: "storage-register",
				Storage: &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "SAN",
					Kind: protocol.StorageKindISCSI, Source: protocol.StorageSource{ISCSI: source}},
				StorageInitialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + source.WWID}}
			prepares := 0
			setForTest(t, &storagePrepareAtFn, func(context.Context, protocol.StorageRegistration, string) (storageAccess, error) {
				prepares++
				return storageAccess{}, errors.New("preparation reached")
			})
			setForTest(t, &nativeRun, func(_ context.Context, name string, _ ...string) ([]byte, error) {
				t.Fatalf("refused initialization reached native tool %s", name)
				return nil, nil
			})
			result, err := e.Execute(context.Background(), command, nil)
			if err != nil || result.Status != "failed" {
				t.Fatalf("initialization result = %+v, %v", result, err)
			}
			if tc.valid {
				if prepares != 1 || result.Error != "preparation reached" {
					t.Fatalf("boundary target did not reach preparation: calls=%d result=%+v", prepares, result)
				}
				if _, err := e.readJournal(command.OperationID + ".json"); err != nil {
					t.Fatalf("accepted target journal is unreadable: %v", err)
				}
			} else {
				if prepares != 0 || result.Error == "" {
					t.Fatalf("invalid target reached preparation: calls=%d result=%+v", prepares, result)
				}
				if _, err := os.Stat(e.stateDir); !os.IsNotExist(err) {
					t.Fatalf("refused input created managed state: %v", err)
				}
			}
			stored := *command.Storage
			nativeSource := *source
			nativeSource.VolumeGroup = "nex_0123456789abcdef0123456789abcdef"
			stored.Source.ISCSI = &nativeSource
			if _, err := validISCSI(stored); (err == nil) != tc.valid {
				t.Fatalf("native target validation differs from admission: %v", err)
			}
		})
	}
}

func TestAppliedRetainsPrewriteFailedInitializationAfterRestart(t *testing.T) {
	for _, target := range []string{"iqn." + strings.Repeat("a", 220), "iqn.test:\vtarget", "iqn.test:tárget"} {
		t.Run(target, func(t *testing.T) {
			e := NewManaged(t.TempDir())
			source := sharedInitializationSource("3600508b400105e210000900000490000")
			source.TargetIQN = target
			command := protocol.Command{OperationID: "initialize-1", Kind: "storage-register",
				Storage: &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "SAN",
					Kind: protocol.StorageKindISCSI, Source: protocol.StorageSource{ISCSI: source}},
				StorageInitialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + source.WWID}}
			allocated := *command.Storage
			allocatedSource := *source
			allocatedSource.VolumeGroup = "nex_0123456789abcdef0123456789abcdef"
			allocated.ID, allocated.Generation, allocated.Source.ISCSI = "repository-1", 1, &allocatedSource
			j := managedJournal{Command: command, AppliedStorage: &allocated, Stage: "validating",
				Result: protocol.Result{OperationID: command.OperationID, Status: "failed", Error: "invalid iSCSI storage source"}}
			if err := e.save(j); err != nil {
				t.Fatal(err)
			}
			local := protocol.StorageRegistration{ID: "local-1", ClusterID: "cluster-1", HostID: "host-1", Name: "Local", Path: "/srv/vms"}
			if err := e.save(managedJournal{Command: protocol.Command{OperationID: "local-register", Kind: "storage-register", Storage: &local},
				Result: protocol.Result{OperationID: "local-register", Status: "succeeded"}}); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(e.stateDir, command.OperationID+".json")
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			setForTest(t, &storagePrepareAtFn, func(context.Context, protocol.StorageRegistration, string) (storageAccess, error) {
				t.Fatal("reporting a terminal failure retried storage preparation")
				return storageAccess{}, nil
			})
			setForTest(t, &nativeRun, func(_ context.Context, name string, _ ...string) ([]byte, error) {
				t.Fatalf("reporting a terminal failure invoked native tool %s", name)
				return nil, nil
			})
			restarted := NewManaged(e.stateDir)
			if _, err := restarted.journals(); err != nil {
				t.Fatalf("historical terminal failure blocked journal loading: %v", err)
			}
			report, checks := restarted.Applied(context.Background())
			if len(report.Storage) != 1 || report.Storage[0].ID != local.ID || len(report.StorageInitializations) != 1 || len(report.Outcomes) != 2 {
				t.Fatalf("historical failure blocked or disappeared from inventory: %+v", report)
			}
			r := report.StorageInitializations[0]
			if err := r.Valid(); err != nil || r.OperationID != command.OperationID || r.Status != "failed" || r.Stage != "validating" ||
				r.Error != j.Result.Error || r.Source.ISCSI.TargetIQN != target || r.Source.ISCSI.VolumeGroup != allocatedSource.VolumeGroup {
				t.Fatalf("historical failure was changed or cannot be reported: %+v, %v", r, err)
			}
			if checks[0].Name != "managed-journal" || checks[0].Status != "healthy" {
				t.Fatalf("historical failure made the journal unhealthy: %+v", checks)
			}
			if result, err := restarted.Execute(context.Background(), command, nil); err != nil || result.Status != "failed" {
				t.Fatalf("refused replay = %+v, %v", result, err)
			}
			after, err := os.ReadFile(path)
			if err != nil || string(before) != string(after) {
				t.Fatalf("reporting or refusing replay changed the original journal: %v", err)
			}
		})
	}
}

func TestJournalHistoricalInitializationAllowanceStaysPrewriteAndValidated(t *testing.T) {
	for name, change := range map[string]func(*managedJournal){
		"pending":            func(j *managedJournal) { j.Result.Status = "pending" },
		"needs attention":    func(j *managedJournal) { j.Result.Status = "needs_attention" },
		"started writing":    func(j *managedJournal) { j.Stage = "initializing" },
		"unspecified stage":  func(j *managedJournal) { j.Stage = "" },
		"wrong confirmation": func(j *managedJournal) { j.Command.StorageInitialization.Confirmation = "INITIALIZE other" },
		"wrong cluster":      func(j *managedJournal) { j.Command.Storage.ClusterID = "../cluster" },
		"extra payload":      func(j *managedJournal) { j.Command.Network = &protocol.NetworkRegistration{} },
		"bad WWID":           func(j *managedJournal) { j.Command.Storage.Source.ISCSI.WWID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			e := NewManaged(t.TempDir())
			source := sharedInitializationSource("3600508b400105e210000900000490000")
			source.TargetIQN = "iqn." + strings.Repeat("a", 220)
			command := protocol.Command{OperationID: "initialize-1", Kind: "storage-register",
				Storage: &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "SAN",
					Kind: protocol.StorageKindISCSI, Source: protocol.StorageSource{ISCSI: source}},
				StorageInitialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + source.WWID}}
			j := managedJournal{Command: command, Stage: "validating", Result: protocol.Result{OperationID: command.OperationID, Status: "failed"}}
			change(&j)
			if err := e.save(j); err != nil {
				t.Fatal(err)
			}
			if _, err := NewManaged(e.stateDir).readJournal(command.OperationID + ".json"); err == nil {
				t.Fatal("historical target allowance bypassed other journal validation")
			}
		})
	}
}

func TestStorageInitializationProjectionBoundsNativeDiagnosticWithoutLosingJournal(t *testing.T) {
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	diagnostic := "wipefs failed: " + strings.Repeat("界", 2000)
	wwid := "3600508b400105e210000900000490000"
	command := protocol.Command{OperationID: "initialize-long-diagnostic", Kind: "storage-register",
		Storage: &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "master-1", Name: "SAN", Kind: protocol.StorageKindISCSI,
			Source: protocol.StorageSource{ISCSI: sharedInitializationSource(wwid)}},
		StorageInitialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + wwid}}
	journal := managedJournal{Command: command, Stage: "initializing",
		Result: protocol.Result{OperationID: command.OperationID, Status: "needs_attention", Error: diagnostic, ObservedAt: time.Now().UTC()}}
	if err := e.save(journal); err != nil {
		t.Fatal(err)
	}
	managed, _ := e.Applied(context.Background())
	if len(managed.StorageInitializations) != 1 {
		t.Fatalf("initialization diagnosis disappeared from heartbeat: %+v", managed.StorageInitializations)
	}
	observed := managed.StorageInitializations[0]
	if len(observed.Error) > 4096 || !utf8.ValidString(observed.Error) || !strings.HasPrefix(observed.Error, "wipefs failed: ") {
		t.Fatalf("wire diagnostic lost its actionable prefix or UTF-8 byte bound: %q", observed.Error)
	}
	raw, err := json.Marshal(observed)
	if err != nil {
		t.Fatal(err)
	}
	var received protocol.StorageInitializationResult
	if err = json.Unmarshal(raw, &received); err != nil || received.Valid() != nil {
		t.Fatalf("native diagnostic makes the inventory heartbeat invalid: %+v, %v", received, err)
	}
	stored, err := e.readJournal(command.OperationID + ".json")
	if err != nil || stored.Result.Error != diagnostic {
		t.Fatalf("wire projection overwrote retained native diagnostic: %+v, %v", stored.Result, err)
	}
}

func TestStorageInitializationSettlementRequiresOriginalCoreTerminalEvidence(t *testing.T) {
	for _, tc := range []struct {
		status, stage string
		settled       bool
	}{
		{status: "pending", stage: "validating"},
		{status: "needs_attention", stage: "initializing"},
		{status: "failed", stage: "initializing"},
		{status: "failed", stage: "validating", settled: true},
		{status: "failed", stage: "abandoned", settled: true},
	} {
		t.Run(tc.status+"-"+tc.stage, func(t *testing.T) {
			e := NewManaged(filepath.Join(t.TempDir(), "managed"))
			if err := os.MkdirAll(e.stateDir, 0700); err != nil {
				t.Fatal(err)
			}
			wwid := "3600508b400105e210000900000490000"
			command := protocol.Command{OperationID: "initialize-settlement", Kind: "storage-register",
				Storage: &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "master-1", Name: "SAN", Kind: protocol.StorageKindISCSI,
					Source: protocol.StorageSource{ISCSI: sharedInitializationSource(wwid)}},
				StorageInitialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + wwid}}
			if err := e.save(managedJournal{Command: command, Stage: tc.stage,
				Result: protocol.Result{OperationID: command.OperationID, Status: tc.status, ObservedAt: time.Now().UTC()}}); err != nil {
				t.Fatal(err)
			}
			id, settled, err := e.SettledStorageInitialization(command.OperationID, "cluster-1", "master-1")
			if err != nil || settled != tc.settled || id != "" {
				t.Fatalf("terminal initialization evidence = %q, %v, %v", id, settled, err)
			}
			if _, settled, err := e.SettledStorageInitialization(command.OperationID, "another-cluster", "master-1"); err == nil || settled {
				t.Fatal("another cluster could settle this initialization")
			}
			if _, settled, err := e.SettledStorageInitialization("missing-operation", "cluster-1", "master-1"); err != nil || settled {
				t.Fatalf("missing native journal was treated as settlement: %v, %v", settled, err)
			}
		})
	}
}

func sharedInitializationSource(wwid string) *protocol.ISCSIStorageSource {
	return &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-01.test:shared", LUN: 1, WWID: wwid, Mode: protocol.ISCSIModeSharedLVM}
}

func TestSharedOnlyISCSIRefusesObsoleteRequestsBeforeNativeWork(t *testing.T) {
	setForTest(t, &nativeRun, func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("invalid iSCSI request reached native commands")
		return nil, nil
	})
	for _, change := range []func(*protocol.StorageRegistration){
		func(s *protocol.StorageRegistration) { s.Source.ISCSI.Mode = "" },
		func(s *protocol.StorageRegistration) { s.Source.ISCSI.Mode = "exclusive" },
		func(s *protocol.StorageRegistration) { s.CredentialReceipt = "receipt-1" },
		func(s *protocol.StorageRegistration) { s.CredentialPresent = true },
		func(s *protocol.StorageRegistration) { s.CredentialRequestID = "credential-1" },
	} {
		s := sharedLVMTestRegistration()
		change(&s)
		if _, err := prepareISCSI(context.Background(), s); err == nil {
			t.Fatalf("obsolete request accepted: %+v", s)
		}
	}
}

func TestSharedLVMInitializationReplayPreservesIdentityWithoutWriting(t *testing.T) {
	setForTest(t, &storagePrepareAtFn, storagePrepareAtFn)
	setForTest(t, &managedStorageReadyFn, managedStorageReadyFn)
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	wwid := "3600508b400105e210000900000490000"
	command := protocol.Command{OperationID: "initialize-1", Kind: "storage-register",
		Storage: &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "SAN", Kind: protocol.StorageKindISCSI,
			Source: protocol.StorageSource{ISCSI: sharedInitializationSource(wwid)}},
		StorageInitialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + wwid}}
	var vg, repositoryID string
	var interrupted []byte
	storagePrepareAtFn = func(ctx context.Context, s protocol.StorageRegistration, _ string) (storageAccess, error) {
		vg, repositoryID = s.Source.ISCSI.VolumeGroup, s.ID
		if !sharedVolumeGroupName.MatchString(vg) || repositoryID == "" {
			t.Fatalf("Core did not allocate identity: %+v", s)
		}
		initialization := ctx.Value(iscsiInitializeKey{}).(iscsiInitialization)
		if err := initialization.Started(); err != nil {
			t.Fatal(err)
		}
		var err error
		interrupted, err = os.ReadFile(filepath.Join(e.stateDir, command.OperationID+".json"))
		if err != nil {
			t.Fatal(err)
		}
		return storageAccess{}, errors.New("write interrupted")
	}
	if result, err := e.Execute(context.Background(), command, nil); err != nil || result.Status != "needs_attention" {
		t.Fatalf("initialization = %+v, %v", result, err)
	}
	// The durable pending journal models process death before the final result was saved.
	if err := os.WriteFile(filepath.Join(e.stateDir, command.OperationID+".json"), interrupted, 0600); err != nil {
		t.Fatal(err)
	}
	e = NewManaged(e.stateDir)
	state, _ := e.Applied(context.Background())
	if len(state.StorageInitializations) != 1 {
		t.Fatalf("fresh Controller cannot recover the unfinished intent: %+v", state)
	}
	pending := state.StorageInitializations[0]
	if pending.OperationID != command.OperationID || pending.ClusterID != "cluster-1" || pending.HostID != "host-1" || pending.Status != "needs_attention" || pending.Stage != "initializing" || pending.Source.ISCSI.VolumeGroup != vg || pending.ExpectedSizeBytes != 1<<40 {
		t.Fatalf("recovered initialization changed identity: %+v", pending)
	}
	wire, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	var exposed map[string]any
	if err := json.Unmarshal(wire, &exposed); err != nil {
		t.Fatal(err)
	}
	if exposed["confirmation"] != nil || exposed["credentials"] != nil {
		t.Fatalf("observation grants destructive authority: %s", wire)
	}
	identity := protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: command.Storage.Source.ISCSI.TargetIQN, LUN: 1, WWID: wwid, VolumeGroupUUID: testVolumeGroupUUID}}
	storagePrepareAtFn = func(ctx context.Context, s protocol.StorageRegistration, _ string) (storageAccess, error) {
		if _, writing := ctx.Value(iscsiInitializeKey{}).(iscsiInitialization); writing {
			t.Fatal("replay was authorized to erase the LUN again")
		}
		if s.ID != repositoryID || s.Source.ISCSI.VolumeGroup != vg {
			t.Fatalf("replay changed durable identity: %+v", s)
		}
		return storageAccess{Path: "/dev/" + vg, Health: "healthy", Available: 2 << 30, Observed: identity}, nil
	}
	managedStorageReadyFn = func(_ context.Context, s protocol.StorageRegistration, _ uint64) (storageAccess, error) {
		return storageAccess{Path: "/dev/" + vg, Health: "healthy", Available: 2 << 30, Observed: identity}, nil
	}
	if result, err := e.Execute(context.Background(), command, nil); err != nil || result.Status != "succeeded" {
		t.Fatalf("replay = %+v, %v", result, err)
	}
	state, _ = e.Applied(context.Background())
	if len(state.StorageInitializations) != 0 || len(state.Storage) != 1 || state.Storage[0].ID != repositoryID || state.Storage[0].Source.ISCSI.VolumeGroup != vg || state.Storage[0].Identity.ISCSI.VolumeGroupUUID != testVolumeGroupUUID {
		t.Fatalf("completed initialization was not adopted intact: %+v", state)
	}
}
