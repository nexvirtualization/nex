// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func sharedClusterStorage() protocol.StorageRegistration {
	storage := *managedSharedLVMCommand().Storage
	storage.ID, storage.Generation = "repo-lvm", 1
	storage.Source.ISCSI.VolumeGroup = "nex_0123456789abcdef0123456789abcdef"
	storage.Path = "/dev/" + storage.Source.ISCSI.VolumeGroup
	storage.Identity.ISCSI = &protocol.ISCSIStorageIdentity{
		TargetIQN: storage.Source.ISCSI.TargetIQN, LUN: storage.Source.ISCSI.LUN,
		WWID: storage.Source.ISCSI.WWID, VolumeGroupUUID: "Xy3abc-1234",
	}
	storage.Capabilities = protocol.StorageCapabilities{VMDisk: true, Thick: true, EligibleHostIDs: []string{storage.HostID}}
	return storage
}

func TestSharedLVMMemberAccessRejectsWrongAndStaleProof(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	storage := sharedClusterStorage()
	writeAppliedClusterStorage(t, master, storage)
	masterURL, err := ClusterMasterURL(member)
	if err != nil {
		t.Fatal(err)
	}
	proof := func() protocol.ClusterStorageAccess {
		return protocol.ClusterStorageAccess{RepositoryID: storage.ID, HostID: member.State.HostID, Generation: storage.Generation,
			Identity: storage.Identity.String(), Readable: true, Writable: true, QEMUWritable: true, Locking: true, ObservedAt: time.Now().UTC()}
	}
	for _, tc := range []struct {
		name   string
		change func(*protocol.ClusterStorageAccess)
	}{
		{"wrong LUN identity", func(access *protocol.ClusterStorageAccess) {
			identity := *storage.Identity.ISCSI
			identity.WWID = "different-lun"
			access.Identity = (protocol.StorageIdentity{ISCSI: &identity}).String()
		}},
		{"wrong volume group", func(access *protocol.ClusterStorageAccess) {
			identity := *storage.Identity.ISCSI
			identity.VolumeGroupUUID = "another-vg"
			access.Identity = (protocol.StorageIdentity{ISCSI: &identity}).String()
		}},
		{"malformed identity", func(access *protocol.ClusterStorageAccess) { access.Identity = "not-json" }},
		{"missing observation", func(access *protocol.ClusterStorageAccess) { access.ObservedAt = time.Time{} }},
		{"stale observation", func(access *protocol.ClusterStorageAccess) {
			access.ObservedAt = time.Now().Add(-clusterStorageAccessFreshness - time.Second)
		}},
		{"future observation", func(access *protocol.ClusterStorageAccess) { access.ObservedAt = time.Now().Add(time.Minute) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := postClusterStorageAccess(context.Background(), member, masterURL, storage.ID, proof()); err != nil {
				t.Fatal(err)
			}
			healthy := ClusterStorageMemberAccess(master, []protocol.StorageRegistration{storage})[0]
			if !healthy.Capabilities.Shared || !slices.Contains(healthy.Capabilities.EligibleHostIDs, member.State.HostID) {
				t.Fatalf("current matching proof did not admit member: %+v", healthy)
			}
			bad := proof()
			tc.change(&bad)
			if err := postClusterStorageAccess(context.Background(), member, masterURL, storage.ID, bad); err != nil {
				t.Fatal(err)
			}
			reported := ClusterStorageMemberAccess(master, []protocol.StorageRegistration{healthy})[0]
			if reported.Capabilities.Shared || slices.Contains(reported.Capabilities.EligibleHostIDs, member.State.HostID) ||
				len(reported.MemberAccess) != 1 || reported.MemberAccess[0].Error == "" || reported.MemberAccess[0].Writable {
				t.Fatalf("invalid proof retained eligible access: %+v", reported)
			}
		})
	}
	access := proof()
	access.ObservedAt = time.Now().Add(-clusterStorageAccessFreshness - time.Second)
	master.clusterStorageAccess[storage.ID][member.State.HostID] = access
	expired := ClusterStorageMemberAccess(master, []protocol.StorageRegistration{storage})[0]
	if expired.Capabilities.Shared || slices.Contains(expired.Capabilities.EligibleHostIDs, member.State.HostID) || !strings.Contains(expired.MemberAccess[0].Error, "stale") {
		t.Fatalf("cached access never expired: %+v", expired)
	}
}

// A member's multipath path health reaches the master's report unchanged, and goes with the
// rest of the proof when that proof turns stale.
func TestSharedLVMMemberAccessCarriesISCSIPaths(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	storage := sharedClusterStorage()
	storage.Source.ISCSI.AdditionalPortals = []string{"san-b.example.test:3260"}
	writeAppliedClusterStorage(t, master, storage)
	masterURL, err := ClusterMasterURL(member)
	if err != nil {
		t.Fatal(err)
	}
	paths := []protocol.ISCSIPathStatus{{Portal: storage.Source.ISCSI.Portal, State: "active"}, {Portal: "san-b.example.test:3260", State: "failed"}}
	access := protocol.ClusterStorageAccess{RepositoryID: storage.ID, HostID: member.State.HostID, Generation: storage.Generation,
		Identity: storage.Identity.String(), Readable: true, Writable: true, QEMUWritable: true, Locking: true, ObservedAt: time.Now().UTC(), ISCSIPaths: paths}
	if err := postClusterStorageAccess(context.Background(), member, masterURL, storage.ID, access); err != nil {
		t.Fatal(err)
	}
	reported := ClusterStorageMemberAccess(master, []protocol.StorageRegistration{storage})[0]
	if len(reported.MemberAccess) != 1 || !slices.Equal(reported.MemberAccess[0].ISCSIPaths, paths) || !reported.Capabilities.Shared {
		t.Fatalf("member paths were not reported: %+v", reported.MemberAccess)
	}
	raw, _ := json.Marshal(reported)
	if !strings.Contains(string(raw), `"iscsi_paths":[{"portal":"san.example.test:3260","state":"active"},{"portal":"san-b.example.test:3260","state":"failed"}]`) {
		t.Fatalf("report JSON lost member paths: %s", raw)
	}
	stale := master.clusterStorageAccess[storage.ID][member.State.HostID]
	stale.ObservedAt = time.Now().Add(-clusterStorageAccessFreshness - time.Second)
	master.clusterStorageAccess[storage.ID][member.State.HostID] = stale
	if expired := ClusterStorageMemberAccess(master, []protocol.StorageRegistration{storage})[0]; expired.MemberAccess[0].ISCSIPaths != nil {
		t.Fatalf("stale proof kept its paths: %+v", expired.MemberAccess[0])
	}
}
