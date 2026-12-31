// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"errors"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestAcceptClusterCommandAdmitsReplaysAndRefusesChangedInput(t *testing.T) {
	s := testStore(t)
	cmd := protocol.Command{OperationID: "req-1", Kind: "cluster-transfer", Cluster: &protocol.ClusterCommand{RequestID: "req-1", Action: "eject",
		Membership: protocol.ClusterMembership{MasterHostID: "master-1"}, MemberHostID: "member-1"}}
	first := acceptClusterCommand(s, ClusterCommandRequest{Command: &cmd})
	if first.Err != nil || first.Replayed || first.Operation.Status != "pending" || first.Operation.Kind != "cluster-transfer" {
		t.Fatalf("first admission = %+v", first)
	}
	if entry := s.State.Journal["req-1"]; entry.Command == nil || entry.Command.Cluster.Action != "eject" {
		t.Fatalf("journal entry = %+v", entry)
	}
	if replay := acceptClusterCommand(s, ClusterCommandRequest{Command: &cmd}); replay.Err != nil || !replay.Replayed {
		t.Fatalf("replay = %+v", replay)
	}
	changed := cmd
	cluster := *cmd.Cluster
	cluster.MemberHostID = "member-2"
	changed.Cluster = &cluster
	if got := acceptClusterCommand(s, ClusterCommandRequest{Command: &changed}); !errors.Is(got.Err, ErrClusterCommandConflict) {
		t.Fatalf("changed input = %+v", got)
	}
	if got := acceptClusterCommand(s, ClusterCommandRequest{OperationID: "req-1"}); got.Err != nil || got.Operation.OperationID != "req-1" {
		t.Fatalf("lookup = %+v", got)
	}
	if got := acceptClusterCommand(s, ClusterCommandRequest{OperationID: "missing"}); !errors.Is(got.Err, ErrClusterCommandNotFound) {
		t.Fatalf("missing lookup = %+v", got)
	}
	vm := protocol.Command{OperationID: "req-2", Kind: "vm-create"}
	if got := acceptClusterCommand(s, ClusterCommandRequest{Command: &vm}); !errors.Is(got.Err, ErrClusterCommandInvalid) {
		t.Fatalf("non-cluster command = %+v", got)
	}
	if got := acceptClusterCommand(s, ClusterCommandRequest{OperationID: "refresh"}); !errors.Is(got.Err, ErrClusterCommandNotFound) {
		t.Fatalf("refresh lookup = %+v", got)
	}
}

func TestAcceptClusterCommandBoundsHostLocalVMPower(t *testing.T) {
	s := testStore(t)
	s.State.HostID, s.State.ClusterID = "host-1", "cluster-1"
	power := func(op string, p protocol.VMPowerRequest) protocol.Command {
		return protocol.Command{OperationID: op, Kind: "vm-power", Power: &p}
	}
	own := protocol.VMPowerRequest{VMID: "vm-1", ClusterID: "cluster-1", HostID: "host-1", Action: "shutdown"}
	cmd := power("power-1", own)
	if got := acceptClusterCommand(s, ClusterCommandRequest{Command: &cmd}); got.Err != nil || got.Replayed || got.Operation.Kind != "vm-power" || got.Operation.Status != "pending" {
		t.Fatalf("own VM power = %+v", got)
	}
	if got := acceptClusterCommand(s, ClusterCommandRequest{Command: &cmd}); got.Err != nil || !got.Replayed {
		t.Fatalf("replay = %+v", got)
	}
	changed := power("power-1", protocol.VMPowerRequest{VMID: "vm-1", ClusterID: "cluster-1", HostID: "host-1", Action: "force-stop"})
	if got := acceptClusterCommand(s, ClusterCommandRequest{Command: &changed}); !errors.Is(got.Err, ErrClusterCommandConflict) {
		t.Fatalf("changed input = %+v", got)
	}
	for _, action := range []string{"reboot", "force-reboot"} {
		opID := "power-" + action
		pCmd := power(opID, protocol.VMPowerRequest{VMID: "vm-1", ClusterID: "cluster-1", HostID: "host-1", Action: action})
		if got := acceptClusterCommand(s, ClusterCommandRequest{Command: &pCmd}); got.Err != nil || got.Replayed || got.Operation.Kind != "vm-power" {
			t.Fatalf("%s = %+v", action, got)
		}
	}
	for name, p := range map[string]protocol.VMPowerRequest{
		"other host":    {VMID: "vm-1", ClusterID: "cluster-1", HostID: "host-2", Action: "start"},
		"other cluster": {VMID: "vm-1", ClusterID: "cluster-2", HostID: "host-1", Action: "start"},
		"suspend":       {VMID: "vm-1", ClusterID: "cluster-1", HostID: "host-1", Action: "suspend"},
		"no VM":         {ClusterID: "cluster-1", HostID: "host-1", Action: "start"},
		"chained":       {VMID: "vm-1", ClusterID: "cluster-1", HostID: "host-1", Action: "start", AfterOperationID: "x"},
	} {
		refused := power("refused-"+name, p)
		if got := acceptClusterCommand(s, ClusterCommandRequest{Command: &refused}); !errors.Is(got.Err, ErrClusterCommandInvalid) {
			t.Fatalf("%s = %+v", name, got)
		}
	}
	if _, ok := s.State.Journal["refused-suspend"]; ok {
		t.Fatal("a refused power command was journaled")
	}
}

// A replayed create keeps the folder Core chose when it first journaled it, without choosing again.
func TestWithVMFolderKeepsAReplayedCreatesFolder(t *testing.T) {
	s := testStore(t)
	spec := *clusterVMTestSpec("12345678-1234-4234-8234-123456789012", "host-1")
	first := protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &spec}
	first = withVMFolder(s, first)
	if first.VM.Folder != protocol.StorageFolder(spec.Name, spec.ID) {
		t.Fatalf("the first create got %q", first.VM.Folder)
	}
	chosen := *first.VM
	chosen.Folder = protocol.NumberedStorageFolder(chosen.Folder, 3)
	s.State.Journal = map[string]JournalEntry{"create-1": {Command: &protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &chosen}}}
	renamed := spec
	renamed.Name = "Renamed"
	if replay := withVMFolder(s, protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &renamed}); replay.VM.Folder != chosen.Folder {
		t.Fatalf("the replay got %q, want %q", replay.VM.Folder, chosen.Folder)
	}
}

// A retried import keeps the file its request chose: the master derives the path again from a
// library that may have changed, which is no change of input. Another URL still is.
func TestARetriedImportKeepsItsFile(t *testing.T) {
	media := protocol.Media{ID: protocol.MediaIDForFile("stor-1", "nex/iso/disc-1a2b3c4d.iso"), StorageID: "stor-1", Name: "disc.iso", File: "nex/iso/disc-1a2b3c4d.iso", URL: "https://downloads.example.org/disc.iso", OperationID: "dl-2", Status: "queued"}
	first := protocol.Command{OperationID: "dl-2", Kind: "iso-import", Media: &media}
	retry := media
	retry.ID, retry.File = protocol.MediaIDForFile("stor-1", "nex/iso/disc.iso"), "nex/iso/disc.iso"
	if !commandsEqualForReplay(&first, &protocol.Command{OperationID: "dl-2", Kind: "iso-import", Media: &retry}) {
		t.Fatal("a retried import with its path derived again was refused as changed input")
	}
	retry.URL = "https://downloads.example.org/other.iso"
	if commandsEqualForReplay(&first, &protocol.Command{OperationID: "dl-2", Kind: "iso-import", Media: &retry}) {
		t.Fatal("a retried import from another URL replayed the first")
	}
}
