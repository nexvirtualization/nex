// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func zfsReplaceCommand(master, member *Store, repositoryID string) protocol.Command {
	return protocol.Command{OperationID: "zfs-replace-op", Kind: "storage-zfs-replace", ZFSReplace: &protocol.ZFSReplaceRequest{
		OperationID: "zfs-replace-op", RepositoryID: repositoryID, ClusterID: master.State.ClusterID, HostID: member.State.HostID,
		// As a pool observation names it: the partition on the selected whole disk.
		OldDevice: "/dev/disk/by-id/" + member.State.HostID + "-part1",
		Device:    protocol.ZFSProvisionDevice{ByID: "/dev/disk/by-id/disk-new", Serial: "new-serial", SizeBytes: 1, Fingerprint: strings.Repeat("a", 64)}}}
}

// The master owns the repository record, so it decides whether the repository and the host
// are its own and then the host that holds the pool does the work.
func TestClusterZFSReplaceForwardsToTheMemberAndRecordsTheNewDisk(t *testing.T) {
	master, member, _, memberServer := cpuPeerPair(t)
	oldProvision, oldReplace := clusterZFSExecuteLocal, clusterZFSReplaceLocal
	defer func() { clusterZFSExecuteLocal, clusterZFSReplaceLocal = oldProvision, oldReplace }()
	clusterZFSExecuteLocal = func(_ context.Context, _ *Store, _ string, repositoryID string, request protocol.ZFSProvisionRequest, host protocol.ZFSProvisionHost) protocol.ZFSProvisionHostResult {
		return protocol.ZFSProvisionHostResult{RepositoryID: repositoryID, ClusterID: request.ClusterID, Name: request.Name, Scope: request.Scope, HostID: host.HostID, Devices: host.Devices, Status: "succeeded"}
	}
	if err := AdvertiseClusterPeerOrigin(context.Background(), member, memberServer.URL); err != nil {
		t.Fatal(err)
	}
	provision := zfsPoolCommand(member.State.HostID)
	provision.ZFSProvision.ClusterID = master.State.ClusterID
	if result, err := ExecuteClusterZFSProvision(context.Background(), master, provision); err != nil || result.Status != "succeeded" {
		t.Fatalf("provision: %+v %v", result, err)
	}
	repositoryID := zfsRepositoryID(provision.OperationID)

	var seen []protocol.ZFSReplaceRequest
	clusterZFSReplaceLocal = func(_ context.Context, s *Store, request protocol.ZFSReplaceRequest) error {
		if s.State.HostID != member.State.HostID {
			t.Errorf("the replacement ran on %s, not on the host that holds the cluster", s.State.HostID)
		}
		seen = append(seen, request)
		return nil
	}
	cmd := zfsReplaceCommand(master, member, repositoryID)
	if result, err := ExecuteClusterZFSReplace(context.Background(), master, cmd); err != nil || result.Status != "succeeded" {
		t.Fatalf("replace: %+v %v", result, err)
	}
	if len(seen) != 1 || seen[0].Device.ByID != "/dev/disk/by-id/disk-new" {
		t.Fatalf("the member was asked for: %+v", seen)
	}
	clusterZFSMu.Lock()
	state, err := loadClusterZFS(master)
	clusterZFSMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	devices := state.Operations[provision.OperationID].Outcomes[member.State.HostID].Devices
	if len(devices) != 1 || devices[0].ByID != "/dev/disk/by-id/disk-new" {
		t.Fatalf("the repository record still names the old disk: %+v", devices)
	}

	// A repository this master does not own is refused without reaching any host.
	unowned := zfsReplaceCommand(master, member, "zfs-not-owned")
	if result, err := ExecuteClusterZFSReplace(context.Background(), master, unowned); err != nil || result.Status != "failed" || len(seen) != 1 {
		t.Fatalf("unowned repository: %+v %v %+v", result, err, seen)
	}
	// Only the master may run the operation at all.
	if result, err := ExecuteClusterZFSReplace(context.Background(), member, cmd); err != nil || result.Status != "failed" || !strings.Contains(result.Error, "only the cluster master") {
		t.Fatalf("member as master: %+v %v", result, err)
	}

	// The member endpoint is mTLS master-only.
	anonymous := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	defer anonymous.CloseIdleConnections()
	body, _ := json.Marshal(cmd.ZFSReplace)
	request, _ := http.NewRequest(http.MethodPost, memberServer.URL+clusterZFSReplacePath, bytes.NewReader(body))
	response, err := anonymous.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous peer status=%d", response.StatusCode)
	}
}

// A host that refuses the replacement is reported as it answered, and nothing rewrites the
// repository record on the strength of an attempt.
func TestClusterZFSReplaceReportsTheHostRefusal(t *testing.T) {
	master, member, _, memberServer := cpuPeerPair(t)
	oldProvision, oldReplace := clusterZFSExecuteLocal, clusterZFSReplaceLocal
	defer func() { clusterZFSExecuteLocal, clusterZFSReplaceLocal = oldProvision, oldReplace }()
	clusterZFSExecuteLocal = func(_ context.Context, _ *Store, _ string, repositoryID string, request protocol.ZFSProvisionRequest, host protocol.ZFSProvisionHost) protocol.ZFSProvisionHostResult {
		return protocol.ZFSProvisionHostResult{RepositoryID: repositoryID, ClusterID: request.ClusterID, Name: request.Name, Scope: request.Scope, HostID: host.HostID, Devices: host.Devices, Status: "succeeded"}
	}
	if err := AdvertiseClusterPeerOrigin(context.Background(), member, memberServer.URL); err != nil {
		t.Fatal(err)
	}
	provision := zfsPoolCommand(member.State.HostID)
	provision.ZFSProvision.ClusterID = master.State.ClusterID
	if _, err := ExecuteClusterZFSProvision(context.Background(), master, provision); err != nil {
		t.Fatal(err)
	}
	clusterZFSReplaceLocal = func(context.Context, *Store, protocol.ZFSReplaceRequest) error {
		return errors.New("/dev/disk/by-id/disk-old is online, so there is nothing to replace")
	}
	cmd := zfsReplaceCommand(master, member, zfsRepositoryID(provision.OperationID))
	result, err := ExecuteClusterZFSReplace(context.Background(), master, cmd)
	if err != nil || result.Status != "needs_attention" || !strings.Contains(result.Error, "is online") {
		t.Fatalf("refusal: %+v %v", result, err)
	}
	clusterZFSMu.Lock()
	state, loadErr := loadClusterZFS(master)
	clusterZFSMu.Unlock()
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if devices := state.Operations[provision.OperationID].Outcomes[member.State.HostID].Devices; devices[0].ByID == "/dev/disk/by-id/disk-new" {
		t.Fatalf("a refused replacement rewrote the repository record: %+v", devices)
	}
}

// A ZFS repository command is addressed to the cluster master, which names the host inside the
// request; the host-identity check that guards every other managed command must not reject it.
func TestClusterZFSCommandsAreAddressedToTheMaster(t *testing.T) {
	for _, kind := range []string{"storage-zfs-provision", "storage-zfs-replace"} {
		if !clusterAddressedCommand(kind) || commandHost(protocol.Command{Kind: kind}) != "" {
			t.Fatalf("%s is not treated as a cluster-addressed command", kind)
		}
	}
	if clusterAddressedCommand("vm-create") {
		t.Fatal("an ordinary managed command was treated as pool-addressed")
	}
}

// A member that is not ready (pending or ejected) must never receive wipefs / zpool replace.
// Membership.Valid already requires every row share the cluster generation, so a lagging
// generation cannot appear in a loadable membership; the ready-status check is what fires.
func TestClusterZFSReplaceRefusesAStaleOrJoiningMember(t *testing.T) {
	master, member, _, memberServer := cpuPeerPair(t)
	oldProvision, oldReplace := clusterZFSExecuteLocal, clusterZFSReplaceLocal
	defer func() { clusterZFSExecuteLocal, clusterZFSReplaceLocal = oldProvision, oldReplace }()
	clusterZFSExecuteLocal = func(_ context.Context, _ *Store, _ string, repositoryID string, request protocol.ZFSProvisionRequest, host protocol.ZFSProvisionHost) protocol.ZFSProvisionHostResult {
		return protocol.ZFSProvisionHostResult{RepositoryID: repositoryID, ClusterID: request.ClusterID, Name: request.Name, Scope: request.Scope, HostID: host.HostID, Devices: host.Devices, Status: "succeeded"}
	}
	if err := AdvertiseClusterPeerOrigin(context.Background(), member, memberServer.URL); err != nil {
		t.Fatal(err)
	}
	provision := zfsPoolCommand(member.State.HostID)
	provision.ZFSProvision.ClusterID = master.State.ClusterID
	if _, err := ExecuteClusterZFSProvision(context.Background(), master, provision); err != nil {
		t.Fatal(err)
	}
	var called atomic.Bool
	clusterZFSReplaceLocal = func(context.Context, *Store, protocol.ZFSReplaceRequest) error {
		called.Store(true)
		return nil
	}
	cmd := zfsReplaceCommand(master, member, zfsRepositoryID(provision.OperationID))

	for _, status := range []string{"pending", "ejected"} {
		called.Store(false)
		clusterPeerMu.Lock()
		state, err := loadClusterPeer(master)
		if err == nil {
			for i := range state.Membership.Members {
				if state.Membership.Members[i].HostID == member.State.HostID {
					state.Membership.Members[i].Status = status
					state.Membership.Members[i].Generation = state.Membership.Generation
				}
			}
			err = saveClusterPeer(master, state)
		}
		clusterPeerMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		result, err := ExecuteClusterZFSReplace(context.Background(), master, cmd)
		if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "not a ready current member") || called.Load() {
			t.Fatalf("status %s: %+v %v called=%v", status, result, err, called.Load())
		}
	}
}

// The member peer route accepts only a request addressed to its own cluster and host.
func TestClusterZFSReplacePeerRefusesAForeignClusterOrHost(t *testing.T) {
	master, member, _, memberServer := cpuPeerPair(t)
	if err := AdvertiseClusterPeerOrigin(context.Background(), member, memberServer.URL); err != nil {
		t.Fatal(err)
	}
	client, err := ClusterMemberPeerClient(master, memberServer.URL, member.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	var called atomic.Bool
	old := clusterZFSReplaceLocal
	defer func() { clusterZFSReplaceLocal = old }()
	clusterZFSReplaceLocal = func(context.Context, *Store, protocol.ZFSReplaceRequest) error {
		called.Store(true)
		return nil
	}
	for _, request := range []protocol.ZFSReplaceRequest{
		{OperationID: "zfs-replace-op", RepositoryID: "zfs-repo", ClusterID: "foreign-cluster", HostID: member.State.HostID,
			OldDevice: "/dev/disk/by-id/old-part1", Device: protocol.ZFSProvisionDevice{ByID: "/dev/disk/by-id/disk-new", Serial: "new", SizeBytes: 1, Fingerprint: strings.Repeat("a", 64)}},
		{OperationID: "zfs-replace-op", RepositoryID: "zfs-repo", ClusterID: member.State.ClusterID, HostID: "other-host",
			OldDevice: "/dev/disk/by-id/old-part1", Device: protocol.ZFSProvisionDevice{ByID: "/dev/disk/by-id/disk-new", Serial: "new", SizeBytes: 1, Fingerprint: strings.Repeat("a", 64)}},
	} {
		called.Store(false)
		body, _ := json.Marshal(request)
		req, _ := http.NewRequest(http.MethodPost, memberServer.URL+clusterZFSReplacePath, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || called.Load() {
			t.Fatalf("foreign binding status=%d called=%v request=%+v", resp.StatusCode, called.Load(), request)
		}
	}
}

// A cancelled command context must not abort a member replacement already in flight, and the
// peer client budget must cover a destructive pool operation rather than the default 15 s.
func TestClusterZFSReplaceDetachesFromCommandCancelAndUsesALongPeerTimeout(t *testing.T) {
	if clusterZFSReplacePeerTimeout <= 15*time.Second {
		t.Fatalf("replace peer timeout %s is not longer than the default peer client budget", clusterZFSReplacePeerTimeout)
	}
	master, member, _, memberServer := cpuPeerPair(t)
	oldProvision, oldReplace := clusterZFSExecuteLocal, clusterZFSReplaceLocal
	defer func() { clusterZFSExecuteLocal, clusterZFSReplaceLocal = oldProvision, oldReplace }()
	clusterZFSExecuteLocal = func(_ context.Context, _ *Store, _ string, repositoryID string, request protocol.ZFSProvisionRequest, host protocol.ZFSProvisionHost) protocol.ZFSProvisionHostResult {
		return protocol.ZFSProvisionHostResult{RepositoryID: repositoryID, ClusterID: request.ClusterID, Name: request.Name, Scope: request.Scope, HostID: host.HostID, Devices: host.Devices, Status: "succeeded"}
	}
	if err := AdvertiseClusterPeerOrigin(context.Background(), member, memberServer.URL); err != nil {
		t.Fatal(err)
	}
	provision := zfsPoolCommand(member.State.HostID)
	provision.ZFSProvision.ClusterID = master.State.ClusterID
	if _, err := ExecuteClusterZFSProvision(context.Background(), master, provision); err != nil {
		t.Fatal(err)
	}
	started, cancelled := make(chan struct{}), make(chan struct{})
	clusterZFSReplaceLocal = func(ctx context.Context, _ *Store, _ protocol.ZFSReplaceRequest) error {
		close(started)
		<-cancelled
		return ctx.Err()
	}
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-started
		cancel()
		close(cancelled)
	}()
	cmd := zfsReplaceCommand(master, member, zfsRepositoryID(provision.OperationID))
	result, err := ExecuteClusterZFSReplace(parent, master, cmd)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("cancelled command aborted the replacement: %+v %v", result, err)
	}
}
