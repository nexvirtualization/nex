// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func renameClusterCommand(id, cluster, old, name string) protocol.Command {
	return protocol.Command{OperationID: id, Kind: "cluster-rename", ClusterRename: &protocol.ClusterRenameRequest{ClusterID: cluster, ExpectedName: old, Name: name}}
}

func TestClusterRenameDurableRetryAndValidation(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	s.State.ClusterName = "Original cluster"
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	before, _ := Membership(s)
	command := renameClusterCommand("rename-1", "cluster-1", "Original cluster", "New cluster")
	if result := ExecuteClusterRename(context.Background(), s, command); result.Status != "succeeded" {
		t.Fatal(result)
	}
	// A new Store view deliberately retains the old cached identity, as a restarted worker does.
	reopened := &Store{dir: s.dir, State: s.State}
	if ClusterName(reopened) != "New cluster" || reopened.State.ClusterID != "cluster-1" {
		t.Fatal("rename was not durable")
	}
	if result := ExecuteClusterRename(context.Background(), reopened, command); result.Status != "succeeded" {
		t.Fatal(result)
	}
	if result := ExecuteClusterRename(context.Background(), s, renameClusterCommand("rename-2", "cluster-1", "New cluster", "Later cluster")); result.Status != "succeeded" {
		t.Fatal(result)
	}
	if result := ExecuteClusterRename(context.Background(), s, command); result.Status != "succeeded" || ClusterName(s) != "Later cluster" {
		t.Fatal("old retry changed a newer name", result)
	}
	for _, bad := range []protocol.Command{
		renameClusterCommand("rename-1", "cluster-1", "Original cluster", "Different cluster"),
		renameClusterCommand("rename-stale", "cluster-1", "Original cluster", "Wrong cluster"),
		renameClusterCommand("rename-other", "cluster-2", "Later cluster", "Wrong cluster"),
		renameClusterCommand("rename-invalid", "cluster-1", "Later cluster", "../invalid"),
	} {
		if result := ExecuteClusterRename(context.Background(), s, bad); result.Status != "failed" {
			t.Fatal(result)
		}
	}
	after, _ := Membership(s)
	if after.Generation != before.Generation || !slices.Contains(after.BackupNames, "Original cluster") || !slices.Contains(after.BackupNames, "New cluster") {
		t.Fatal(after)
	}
	if !managedCommand(command.Kind) || !clusterAddressedCommand(command.Kind) {
		t.Fatal("rename missing from managed dispatch")
	}
	editPeerState(t, s, func(state *clusterPeerState) { state.Transfer = &clusterTransferRecord{Frozen: true} })
	if result := ExecuteClusterRename(context.Background(), s, renameClusterCommand("rename-frozen", "cluster-1", "Later cluster", "Wrong cluster")); result.Status != "failed" || ClusterName(s) != "Later cluster" {
		t.Fatal("rename bypassed the authority freeze", result)
	}
}

func TestClusterRenameMemberReceivesSignedNameAndReceipts(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	master.State.ClusterName = "Original cluster"
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	cmd := renameClusterCommand("rename-1", "cluster-1", "Original cluster", "New cluster")
	if result := ExecuteClusterRename(context.Background(), member, cmd); result.Status != "failed" {
		t.Fatal(result)
	}
	if result := ExecuteClusterRename(context.Background(), master, cmd); result.Status != "succeeded" {
		t.Fatal(result)
	}
	if ClusterName(member) != "New cluster" {
		t.Fatal("member did not adopt signed cluster name")
	}
	record := storedReplica(t, member)
	if record == nil || record.Replica.Membership.Renames[cmd.OperationID] != *cmd.ClusterRename {
		t.Fatal("promotion replica lost retry receipt")
	}
}

func TestClusterRenameRetainsHistoricalBackupFolders(t *testing.T) {
	s := seedBackupMaster(t)
	if s.State.ClusterName == "" {
		s.State.ClusterName = "Original cluster"
	}
	mount := t.TempDir()
	seedSharedBackupTree(t, s, mount)
	backend := restoreFilesystemTestBackend(t, s, mount)
	before, err := scanBackupRepository(context.Background(), s, backend, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	if result := ExecuteClusterRename(context.Background(), s, renameClusterCommand("rename-1", s.State.ClusterID, s.State.ClusterName, "New cluster")); result.Status != "succeeded" {
		t.Fatal(result)
	}
	after, err := scanBackupRepository(context.Background(), s, backend, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Points) != len(before.Points) || after.Incomplete != before.Incomplete {
		t.Fatalf("rename lost repository evidence: before %+v after %+v", before, after)
	}
	for i, point := range after.Points {
		if point.Path != before.Points[i].Path {
			t.Fatal("historical backup moved")
		}
	}
	vm := protocol.VMCreateSpec{ID: "vm-1", Name: "app"}
	at := time.Now().UTC()
	want := protocol.BackupPointPath("site-a", "New cluster", s.State.ClusterID, protocol.BackupLayoutVMs, vm.Name, vm.ID, protocol.BackupPointID(at, s.State.HostID+"/op-new"))
	if got := newBackupPointPath(s, protocol.BackupRepository{SiteName: "site-a"}, protocol.BackupLayoutVMs, vm.Name, vm.ID, "op-new", at); got != want {
		t.Fatalf("new backup did not use renamed cluster: %q", got)
	}
}

func TestDefaultClusterName(t *testing.T) {
	if defaultClusterName("node1") != "node1 cluster" {
		t.Fatal("wrong default")
	}
	if name := defaultClusterName(strings.Repeat("n", 253)); len(name) > 200 || !protocol.ValidResourceName(name) {
		t.Fatal(name)
	}
}

func TestClusterRenameFreshControllerEnrollmentUsesDurableName(t *testing.T) {
	first, firstTrust := issuingController(t, "")
	second, secondTrust := issuingController(t, "")
	s := testStore(t)
	if err := Enroll(context.Background(), s, first.URL, firstTrust, "token", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	clusterID := s.State.ClusterID
	if result := ExecuteClusterRename(context.Background(), s, renameClusterCommand("rename-1", clusterID, s.State.ClusterName, "Renamed cluster")); result.Status != "succeeded" {
		t.Fatal(result)
	}
	if err := Enroll(context.Background(), s, second.URL, secondTrust, "token", "", ""); err != nil {
		t.Fatal(err)
	}
	if s.State.ClusterID != clusterID || s.State.ClusterName != "Renamed cluster" {
		t.Fatal("replacement Controller did not receive renamed identity")
	}
}
