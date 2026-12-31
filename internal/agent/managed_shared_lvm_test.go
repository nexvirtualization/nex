// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func managedSharedLVMCommand() protocol.Command {
	storage := protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "master-1", Name: "SAN", Kind: protocol.StorageKindISCSI,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test:3260", TargetIQN: "iqn.2026-10.test:nex.shared", LUN: 1,
			WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM}}}
	return protocol.Command{OperationID: "shared-lvm-register", Kind: "storage-register", Storage: &storage,
		StorageInitialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + storage.Source.ISCSI.WWID}}
}

// Core offers iSCSI multipathing only when the multipath tools are present beside shared LVM.
func TestReportAdvertisesMultipathOnlyWithTools(t *testing.T) {
	for _, tools := range []bool{true, false} {
		var capabilities []string
		_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var request protocol.ReportRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				http.Error(w, "invalid report", http.StatusBadRequest)
				return
			}
			capabilities = request.Capabilities
			json.NewEncoder(w).Encode(protocol.ReportResponse{})
		}))
		setAgentSeam(t, &sharedLVMAvailable, func() bool { return true })
		setAgentSeam(t, &multipathAvailable, func() bool { return tools })
		resetISCSIInspectionProbe(t, func(context.Context) bool { return true })
		s := testStore(t)
		s.State = identity
		if err := report(context.Background(), s, NewMonitor(time.Second, nil), RunConfig{ProbeInterval: time.Second, ProbeTimeout: time.Second}); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(capabilities, protocol.ISCSISharedLVMCapability) || slices.Contains(capabilities, protocol.ISCSIMultipathCapability) != tools {
			t.Fatalf("tools present %v: capabilities %v", tools, capabilities)
		}
	}
}

func TestManagedSharedLVMRegistrationAdmission(t *testing.T) {
	for _, tc := range []struct {
		name       string
		change     func(*Store, *protocol.ClusterMembership, *protocol.Command)
		inspection bool
		sharedLVM  bool
		multipath  bool
		want       string
	}{
		{name: "master initializes", inspection: true, sharedLVM: true},
		{name: "multipath master", inspection: true, sharedLVM: true, multipath: true, change: func(_ *Store, _ *protocol.ClusterMembership, cmd *protocol.Command) {
			cmd.Storage.Source.ISCSI.AdditionalPortals = []string{"san-b.example.test:3260"}
		}},
		{name: "multipath without tools", inspection: true, sharedLVM: true, want: "multipath tools", change: func(_ *Store, _ *protocol.ClusterMembership, cmd *protocol.Command) {
			cmd.Storage.Source.ISCSI.AdditionalPortals = []string{"san-b.example.test:3260"}
		}},
		{name: "explicit identity without initialization", inspection: true, sharedLVM: true, want: "only by initializing", change: func(_ *Store, _ *protocol.ClusterMembership, cmd *protocol.Command) {
			cmd.Storage.ID, cmd.Storage.Source.ISCSI.VolumeGroup = "client-repo", "nex_0123456789abcdef0123456789abcdef"
			cmd.StorageInitialization = nil
		}},
		{name: "explicit identity with initialization", inspection: true, sharedLVM: true, want: "Core names its volume group", change: func(_ *Store, _ *protocol.ClusterMembership, cmd *protocol.Command) {
			cmd.Storage.ID = "client-repo"
		}},
		{name: "client volume group", inspection: true, sharedLVM: true, want: "Core names its volume group", change: func(_ *Store, _ *protocol.ClusterMembership, cmd *protocol.Command) {
			cmd.Storage.Source.ISCSI.VolumeGroup = "nex_0123456789abcdef0123456789abcdef"
		}},
		{name: "no initialization", inspection: true, sharedLVM: true, want: "only by initializing", change: func(_ *Store, _ *protocol.ClusterMembership, cmd *protocol.Command) {
			cmd.StorageInitialization = nil
		}},
		{name: "invalid confirmation", inspection: true, sharedLVM: true, want: "WWID confirmation", change: func(_ *Store, _ *protocol.ClusterMembership, cmd *protocol.Command) {
			cmd.StorageInitialization.Confirmation = "INITIALIZE another-lun"
		}},
		{name: "member initializes", inspection: true, sharedLVM: true, want: "cluster master", change: func(_ *Store, membership *protocol.ClusterMembership, _ *protocol.Command) {
			membership.MasterHostID = "other-master"
		}},
		{name: "foreign cluster", inspection: true, sharedLVM: true, want: "cluster master", change: func(_ *Store, _ *protocol.ClusterMembership, cmd *protocol.Command) {
			cmd.Storage.ClusterID = "other-cluster"
		}},
		{name: "missing sanlock identity", inspection: true, sharedLVM: true, want: "sanlock identity", change: func(_ *Store, membership *protocol.ClusterMembership, _ *protocol.Command) {
			membership.Members[0].SanlockHostID = 0
		}},
		{name: "nonready sanlock identity", inspection: true, sharedLVM: true, want: "sanlock identity", change: func(_ *Store, membership *protocol.ClusterMembership, _ *protocol.Command) {
			membership.Members[0].Status = "pending"
		}},
		{name: "no initialization runtime", sharedLVM: true, want: "capabilities"},
		{name: "no shared LVM runtime", inspection: true, want: "capabilities"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetISCSIInspectionProbe(t, func(context.Context) bool { return tc.inspection })
			previous := sharedLVMAvailable
			sharedLVMAvailable = func() bool { return tc.sharedLVM }
			t.Cleanup(func() { sharedLVMAvailable = previous })
			setAgentSeam(t, &multipathAvailable, func() bool { return tc.multipath })
			s := &Store{State: State{ClusterID: "cluster-1", HostID: "master-1"}}
			membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Members: []protocol.ClusterMember{{HostID: "master-1", Status: "ready", SanlockHostID: 1}}}
			cmd := managedSharedLVMCommand()
			if tc.change != nil {
				tc.change(s, &membership, &cmd)
			}
			err := admitManagedSharedLVMRegistration(context.Background(), s, membership, cmd)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("valid registration refused: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("admission = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestManagedWorkerRejectsExplicitSharedLVMImportWithoutEffects(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	cmd := managedSharedLVMCommand()
	cmd.Storage.ID, cmd.Storage.Generation = "client-repo", 1
	cmd.Storage.Source.ISCSI.VolumeGroup = "nex_0123456789abcdef0123456789abcdef"
	cmd.StorageInitialization = nil
	ctx, cancel := context.WithCancel(context.Background())
	commands, completed := make(chan protocol.Command, 1), make(chan managedCompletion, 1)
	done := make(chan struct{})
	go func() { defer close(done); managedWorker(ctx, s.dir, s.State, commands, completed) }()
	defer func() { cancel(); <-done }()
	commands <- cmd
	select {
	case completion := <-completed:
		if completion.err != nil || completion.result.Status != "failed" || !strings.Contains(completion.result.Error, "only by initializing") {
			t.Fatalf("explicit shared LVM import = %+v", completion)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("shared LVM refusal blocked")
	}
	if _, err := os.Stat(filepath.Join(s.dir, vmhost.JournalDir, cmd.OperationID+".json")); !os.IsNotExist(err) {
		t.Fatalf("client import reached the engine journal: %v", err)
	}
}

func TestAuthenticatedMemberSharedLVMImportRetainsGeneratedIdentity(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	offered := sharedClusterStorage()
	// A conflicting local source makes import stop before any native iSCSI effects.
	// Reaching this refusal proves the authenticated path accepts Core's generated ID/VG.
	conflict := offered
	conflict.ID, conflict.HostID = "existing-repo", member.State.HostID
	writeAppliedClusterStorage(t, member, conflict)
	masterURL, _ := memberOfferedStorage(t, master, member, offered)
	if err := ReconcileClusterStorage(context.Background(), member, masterURL, offered.ID); err == nil || !strings.Contains(err.Error(), "already registered on this host") {
		t.Fatalf("authenticated shared LVM import = %v", err)
	}
	if got := refusedStorageOutcomes(t, member); got != 1 {
		t.Fatalf("authenticated import produced %d engine outcomes, want 1", got)
	}
}

func TestManagedWorkerFreshSharedLVMInitializationKeepsIdentityOnRetry(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	// An unavailable native tool stops before any device access. The worker's
	// startup snapshot still predates the live report handshake.
	t.Setenv("PATH", t.TempDir())
	resetISCSIInspectionProbe(t, func(context.Context) bool { return true })
	setAgentSeam(t, &sharedLVMAvailable, func() bool { return true })
	ctx, cancel := context.WithCancel(context.Background())
	commands, completed := make(chan protocol.Command, 1), make(chan managedCompletion, 1)
	done := make(chan struct{})
	go func() { defer close(done); managedWorker(ctx, s.dir, s.State, commands, completed) }()
	defer func() { cancel(); <-done }()
	command := managedSharedLVMCommand()
	var source protocol.StorageSource
	for attempt := range 2 {
		commands <- command
		select {
		case result := <-completed:
			if result.err != nil || result.result.Status != "failed" {
				t.Fatalf("native pre-write refusal = %+v", result)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("fresh worker did not complete initialization admission")
		}
		managed, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(context.Background())
		if !managedVMChecksReady(checks) || len(managed.StorageInitializations) != 1 {
			t.Fatalf("initialization recovery inventory = %+v, checks = %+v", managed.StorageInitializations, checks)
		}
		pending := managed.StorageInitializations[0]
		if pending.OperationID != command.OperationID || pending.ClusterID != s.State.ClusterID || pending.HostID != s.State.HostID ||
			pending.Source.ISCSI == nil || pending.Source.ISCSI.VolumeGroup == "" || pending.Status != "failed" {
			t.Fatalf("Core did not retain its generated initialization identity: %+v", pending)
		}
		if attempt == 0 {
			source = pending.Source
		} else if pending.Source.ISCSI.VolumeGroup != source.ISCSI.VolumeGroup {
			t.Fatalf("retry allocated a second volume group: %q -> %q", source.ISCSI.VolumeGroup, pending.Source.ISCSI.VolumeGroup)
		}
	}
}

func writeSharedInitializationJournal(t *testing.T, s *Store, command protocol.Command, stage, status string) {
	t.Helper()
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"command": command, "stage": stage,
		"result": protocol.Result{OperationID: command.OperationID, Status: status, ObservedAt: time.Now().UTC()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, command.OperationID+".json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestClusterJoinPrecheckRetainsIDLessStorageInitialization(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	command := managedSharedLVMCommand()
	writeSharedInitializationJournal(t, s, command, "", "pending")
	if err := ClusterJoinPrecheck(context.Background(), s, nil); err == nil || !strings.Contains(err.Error(), "unresolved storage initialization") {
		t.Fatalf("joining would lose pending Core initialization authority: %v", err)
	}
}

func TestAbandonStorageInitializationRequiresCurrentMasterJournalScope(t *testing.T) {
	for _, journalCluster := range []string{"cluster-1", "previous-cluster"} {
		t.Run(journalCluster, func(t *testing.T) {
			s := peerStore(t, "master-1", "cluster-1")
			if err := EnsureClusterMembership(s); err != nil {
				t.Fatal(err)
			}
			command := managedSharedLVMCommand()
			command.Storage.ClusterID = journalCluster
			// Only the cluster that verified abandonment can replay it.
			// The operation ID alone cannot establish authority.
			writeSharedInitializationJournal(t, s, command, "abandoned", "failed")
			request := protocol.ClusterRequest{RequestID: command.OperationID, Action: "storage-abandon-initialization", ClusterID: s.State.ClusterID, HostID: s.State.HostID}
			result := ExecuteStorageAbandonInitialization(context.Background(), s, request)
			if journalCluster == s.State.ClusterID {
				if result.Status != "succeeded" {
					t.Fatalf("Core-owned completed abandonment was not replayable: %+v", result)
				}
			} else if result.Status != "failed" || !strings.Contains(result.Error, "was not started by this cluster master") {
				t.Fatalf("another cluster's initialization was abandonable: %+v", result)
			}
		})
	}
}

// The cluster master attaches a LUN's existing Nex volume group only with the operator's import
// confirmation; a LUN is never registered without either an import or an initialization.
func TestManagedSharedLVMImportAdmission(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*protocol.ClusterMembership, *protocol.Command)
		want   string
	}{
		{name: "master imports"},
		{name: "member imports", want: "cluster master", change: func(membership *protocol.ClusterMembership, _ *protocol.Command) {
			membership.MasterHostID = "other-master"
		}},
		{name: "neither import nor initialization", want: "only by initializing", change: func(_ *protocol.ClusterMembership, cmd *protocol.Command) {
			cmd.StorageImport = nil
		}},
		{name: "import and initialization", want: "not both", change: func(_ *protocol.ClusterMembership, cmd *protocol.Command) {
			cmd.StorageInitialization = &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + cmd.Storage.Source.ISCSI.WWID}
		}},
		{name: "initialization confirmation", want: "WWID confirmation", change: func(_ *protocol.ClusterMembership, cmd *protocol.Command) {
			cmd.StorageImport.Confirmation = "INITIALIZE " + cmd.Storage.Source.ISCSI.WWID
		}},
		{name: "missing sanlock identity", want: "sanlock identity", change: func(membership *protocol.ClusterMembership, _ *protocol.Command) {
			membership.Members[0].SanlockHostID = 0
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetISCSIInspectionProbe(t, func(context.Context) bool { return true })
			previous := sharedLVMAvailable
			sharedLVMAvailable = func() bool { return true }
			t.Cleanup(func() { sharedLVMAvailable = previous })
			s := &Store{State: State{ClusterID: "cluster-1", HostID: "master-1"}}
			membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Members: []protocol.ClusterMember{{HostID: "master-1", Status: "ready", SanlockHostID: 1}}}
			cmd := managedSharedLVMCommand()
			cmd.Storage.Source.ISCSI.VolumeGroup = "nex_0123456789abcdef0123456789abcdef"
			cmd.StorageInitialization = nil
			cmd.StorageImport = &protocol.StorageImportRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "IMPORT " + cmd.Storage.Source.ISCSI.WWID}
			if tc.change != nil {
				tc.change(&membership, &cmd)
			}
			err := admitManagedSharedLVMRegistration(context.Background(), s, membership, cmd)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("confirmed import refused: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("admission = %v, want %q", err, tc.want)
			}
		})
	}
}
