// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"github.com/nexvirtualization/nex/internal/protocol"
	"strings"
	"testing"
	"time"
)

func TestClusterRemoteStoragePlacementUsesFreshCoreMemberObservation(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	const member = "member-core"
	if _, err := a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname) VALUES(?,?,?)", member, cluster, "member"); err != nil {
		t.Fatal(err)
	}
	storage := protocol.StorageRegistration{
		ID: "cluster-nfs", ClusterID: cluster, HostID: master.HostID, Name: "Cluster NFS", Kind: protocol.StorageKindNFS,
		Generation: 3, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/guests"}},
		Access:       protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true},
		MemberAccess: []protocol.ClusterStorageAccess{{RepositoryID: "cluster-nfs", HostID: member, Generation: 3, Identity: "nfs-fsid", Readable: true, Writable: true, QEMUWritable: true, Locking: true, ObservedAt: time.Now().UTC()}},
	}
	command, err := json.Marshal(protocol.Command{OperationID: "cluster-nfs-op", Kind: "storage-register", Storage: &storage})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.c.db.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", "cluster-nfs-op", master.HostID, "storage-register", "cluster-nfs-request", "succeeded", "", stamp(), stamp(), "system"); err != nil {
		t.Fatal(err)
	}
	if _, err = a.c.db.Exec("INSERT INTO managed_resources VALUES(?,?,?,?,?,?,?,?,?)", storage.ID, "storage-register", cluster, master.HostID, storage.Name, "cluster-nfs-request", string(command), string(command), "cluster-nfs-op"); err != nil {
		t.Fatal(err)
	}
	tx, err := a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = a.c.readyStorageForHost(tx, storage.ID, cluster, member); err != nil {
		t.Fatalf("fresh Core member observation was not usable: %v", err)
	}
	storage.MemberAccess[0].ObservedAt = time.Now().Add(-a.c.cfg.StaleAfter - time.Second)
	command, _ = json.Marshal(protocol.Command{OperationID: "cluster-nfs-op", Kind: "storage-register", Storage: &storage})
	if _, err = tx.Exec("UPDATE managed_resources SET command=? WHERE id=?", string(command), storage.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = a.c.readyStorageForHost(tx, storage.ID, cluster, member); err == nil {
		t.Fatal("stale member access permitted placement")
	}
	storage.Kind, storage.MemberAccess[0].ObservedAt = protocol.StorageKindISCSI, time.Now().UTC()
	command, _ = json.Marshal(protocol.Command{OperationID: "cluster-nfs-op", Kind: "storage-register", Storage: &storage})
	if _, err = tx.Exec("UPDATE managed_resources SET command=? WHERE id=?", string(command), storage.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = a.c.readyStorageForHost(tx, storage.ID, cluster, member); err == nil {
		t.Fatal("iSCSI member placement permitted")
	}
}

func TestFreshControllerAdoptsMemberVMUsingMasterRemoteStorage(t *testing.T) {
	for _, stale := range []bool{false, true} {
		t.Run(map[bool]string{false: "current access", true: "stale access"}[stale], func(t *testing.T) {
			a := newClient(t)
			site := a.site()
			master := a.enroll(a.token(site, ""), csr(t))
			member := a.enroll(a.token(site, ""), csr(t))
			cluster := a.clusterOf(master.HostID)
			membership := protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{
				{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
				{HostID: member.HostID, Hostname: member.HostID, CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
			}}
			remote := protocol.StorageRegistration{
				ID: "cluster-nfs", ClusterID: cluster, HostID: master.HostID, Name: "Cluster NFS", Kind: protocol.StorageKindNFS,
				Generation: 1, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/guests"}},
				MemberAccess: []protocol.ClusterStorageAccess{{RepositoryID: "cluster-nfs", HostID: member.HostID, Generation: 1, Identity: "nfs-fsid", Readable: true, Writable: true, QEMUWritable: true, Locking: true, ObservedAt: time.Now().UTC()}},
			}
			if stale {
				remote.MemberAccess[0].ObservedAt = time.Now().Add(-time.Hour)
			}
			// The master owns the repository definition. A replacement Controller must
			// retain that single row while accepting the member's Core-defined VM.
			a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership, Storage: []protocol.StorageRegistration{remote}}}})
			guest := vmSpec(cluster, member.HostID, "member-guest", remote.ID, "member-net", "")
			guest.ID = "2f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
			memberShadow := remote
			memberShadow.Name, memberShadow.Path = "member overwrite attempt", "/member-only-path"
			a.report(certificate(t, member.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership, Storage: []protocol.StorageRegistration{memberShadow}, Networks: []protocol.NetworkRegistration{{ID: "member-net", ClusterID: cluster, HostID: member.HostID, Name: "member network", Kind: "bridge", Source: "br0", Uplink: "nex0"}}, VMs: []protocol.VMCreateSpec{guest}}}})
			var vms []managedAppliance
			read(t, a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
			if len(vms) != 1 || vms[0].ID != guest.ID || vms[0].ClusterID != cluster || vms[0].HostID != member.HostID || vms[0].Status != "succeeded" {
				t.Fatalf("member VM backed by master remote storage was not adopted: %+v", vms)
			}
			var storages []protocol.StorageRegistration
			read(t, a.call("GET", "/api/v1/storage", nil, nil, 200), &storages)
			if len(storages) != 1 || storages[0].HostID != master.HostID || storages[0].Name != remote.Name || storages[0].Path != remote.Path {
				t.Fatalf("member report overwrote master-owned remote storage: %+v", storages)
			}
			if stale {
				tx, err := a.c.db.Begin()
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				if _, err := a.c.readyStorageForHost(tx, remote.ID, cluster, member.HostID); err == nil {
					t.Fatal("adoption admitted placement on stale storage access")
				}
			}
		})
	}
}
