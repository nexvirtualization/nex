// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestDirectoryBackedMediaAdoptionPruningAndMemberUsability(t *testing.T) {
	l := newTransferLab(t)
	now := time.Now().UTC()

	// Share storage with master + healthy member access.
	smb := protocol.StorageRegistration{
		ID:        "cluster-smb",
		ClusterID: l.master.cluster,
		HostID:    l.master.id,
		Name:      "ISO share",
		Kind:      protocol.StorageKindSMB,
		Source:    protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: "nas.example.test", Share: "isos"}},
		Capabilities: protocol.StorageCapabilities{
			VMDisk:          true,
			ISO:             true,
			Thin:            true,
			EligibleHostIDs: []string{l.master.id, l.member.id},
		},
		MemberAccess: []protocol.ClusterStorageAccess{{
			RepositoryID: "cluster-smb",
			HostID:       l.member.id,
			Generation:   1,
			Readable:     true,
			Writable:     true,
			ObservedAt:   now,
		}},
		Generation: 1,
	}
	netReg := protocol.NetworkRegistration{
		ID:         "cluster-vlan",
		ClusterID:  l.master.cluster,
		HostID:     l.master.id,
		Name:       "Guests",
		Kind:       "vlan",
		Source:     protocol.GuestBridge("nex1", 100),
		Uplink:     "nex1",
		VLAN:       100,
		Generation: 1,
		MemberAccess: []protocol.ClusterNetworkAccess{{
			NetworkID:     "cluster-vlan",
			HostID:        l.member.id,
			Generation:    1,
			Bridge:        protocol.GuestBridge("nex1", 100),
			UplinkPresent: true,
			ObservedAt:    now,
		}},
	}
	rootISO := protocol.Media{
		ID:        protocol.MediaIDForFile(smb.ID, "debian-13.iso"),
		ClusterID: l.master.cluster,
		HostID:    l.master.id,
		StorageID: smb.ID,
		Name:      "debian-13.iso",
		File:      "debian-13.iso",
		SizeBytes: 65536,
		Status:    "succeeded",
	}
	subISO := protocol.Media{
		ID:        protocol.MediaIDForFile(smb.ID, "windows/win11.iso"),
		ClusterID: l.master.cluster,
		HostID:    l.master.id,
		StorageID: smb.ID,
		Name:      "win11.iso",
		File:      "windows/win11.iso",
		SizeBytes: 131072,
		Status:    "succeeded",
	}
	l.master.inv.Managed.Storage = []protocol.StorageRegistration{smb}
	l.master.inv.Managed.Networks = []protocol.NetworkRegistration{netReg}
	l.master.inv.Managed.Media = []protocol.Media{rootISO, subISO}
	l.master.inv.Managed.MediaScannedStorages = []string{smb.ID}

	l.send(&l.master, nil)
	l.send(&l.member, nil)

	listMedia := func() []protocol.Media {
		t.Helper()
		var out []protocol.Media
		read(t, l.a.call(http.MethodGet, "/api/v1/media", nil, nil, http.StatusOK), &out)
		return out
	}
	got := listMedia()
	if len(got) != 2 {
		t.Fatalf("expected 2 discovered ISOs without SHA-256, got %+v", got)
	}

	// The member can create a VM using it because its storage access is readable.
	l.send(&l.member, nil)
	tx, err := l.a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.a.c.readyMediaForHost(tx, subISO.ID, l.master.cluster, l.member.id); err != nil {
		tx.Rollback()
		t.Fatalf("shared-storage ISO should be usable on healthy member: %v", err)
	}
	tx.Rollback()

	// An unscanned share is absent from MediaScannedStorages. Keep its ISOs.
	l.master.inv.Managed.Media = nil
	l.master.inv.Managed.MediaScannedStorages = nil
	l.send(&l.master, nil)
	if len(listMedia()) != 2 {
		t.Fatalf("unscanned share pruned existing ISOs: %+v", listMedia())
	}

	// Once scanned again with subISO externally removed, only subISO is pruned.
	l.master.inv.Managed.Media = []protocol.Media{rootISO}
	l.master.inv.Managed.MediaScannedStorages = []string{smb.ID}
	l.send(&l.master, nil)
	got = listMedia()
	if len(got) != 1 || got[0].ID != rootISO.ID || got[0].File != "debian-13.iso" {
		t.Fatalf("expected only rootISO after external deletion, got %+v", got)
	}

	// Copying subISO back onto the share re-adopts cleanly without hitting operations.request_id UNIQUE.
	l.master.inv.Managed.Media = []protocol.Media{rootISO, subISO}
	l.send(&l.master, nil)
	if len(listMedia()) != 2 {
		t.Fatalf("expected re-added ISO to re-adopt cleanly, got %+v", listMedia())
	}

	// A member's stale tombstone for the shared repository the master still holds removes nothing.
	gone := smb
	gone.HostID, gone.Tombstone, gone.MemberAccess = l.member.id, true, nil
	l.member.inv.Managed.Storage = []protocol.StorageRegistration{gone}
	l.send(&l.member, nil)
	l.member.inv.Managed.Storage = nil
	if len(listMedia()) != 2 {
		t.Fatalf("a member's stale tombstone deleted the master's shared ISOs: %+v", listMedia())
	}

	// Unhealthy member storage makes the shared ISO unusable on that member while still usable on the master.
	l.master.inv.Managed.Storage[0].MemberAccess[0].Readable = false
	l.master.inv.Managed.Storage[0].MemberAccess[0].Error = "mount offline"
	l.send(&l.master, nil)
	tx, err = l.a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.a.c.readyMediaForHost(tx, subISO.ID, l.master.cluster, l.member.id); err == nil {
		tx.Rollback()
		t.Fatal("shared-storage ISO was allowed on a member with offline storage")
	}
	if _, err := l.a.c.readyMediaForHost(tx, subISO.ID, l.master.cluster, l.master.id); err != nil {
		tx.Rollback()
		t.Fatalf("master lost usability of its own shared-storage ISO: %v", err)
	}
	tx.Rollback()

	// A stale former master must not overwrite or prune the master's shared ISO rows.
	promoted := l.transferMembership(3, l.member.id)
	l.member.inv.Managed.Membership = promoted
	l.member.inv.Managed.Storage = []protocol.StorageRegistration{smb}
	l.member.inv.Managed.Storage[0].HostID = l.member.id
	l.member.inv.Managed.Media = []protocol.Media{rootISO, subISO}
	l.member.inv.Managed.MediaScannedStorages = []string{smb.ID}
	l.send(&l.member, nil)

	l.master.inv.Managed.Media = nil
	l.master.inv.Managed.MediaScannedStorages = []string{smb.ID}
	l.send(&l.master, nil)
	if len(listMedia()) != 2 {
		t.Fatalf("returning former master pruned current master's shared ISOs: %+v", listMedia())
	}
}

func TestDirectoryBackedMediaDownloadNameSanitizationFailedRowAndSettledRace(t *testing.T) {
	l := newManagedLab(t)

	// The on-disk name replaces spaces with underscores.
	req := map[string]any{
		"request_id": "dl-spaces",
		"storage_id": l.storage,
		"name":       "Debian 13 Netinst.iso",
		"url":        "https://example.org/debian.iso",
	}
	var queued protocol.Media
	read(t, l.a.call(http.MethodPost, "/api/v1/media/download", req, nil, http.StatusCreated), &queued)
	if cmds := l.report().Commands; len(cmds) != 1 {
		t.Fatalf("download not dispatched: %+v", cmds)
	}

	// settledOps protects a completed import from pruning until StorageMonitor sees it.
	inv := &protocol.Inventory{Hostname: "core", Managed: hostDefaults(l.host.HostID)}
	inv.Managed.MediaScannedStorages = []string{l.storage}
	l.seq++
	l.a.report(l.cert, protocol.ReportRequest{
		Version:      protocol.Version,
		Sequence:     l.seq,
		Capabilities: l.caps,
		Inventory:    inv,
		Results:      []protocol.Result{{OperationID: queued.OperationID, Status: "succeeded"}},
	})
	var listed []protocol.Media
	read(t, l.a.call(http.MethodGet, "/api/v1/media", nil, nil, http.StatusOK), &listed)
	if len(listed) != 1 || listed[0].ID != queued.ID {
		t.Fatalf("settled download was falsely pruned by pre-upload scan: %+v", listed)
	}

	// Next heartbeat includes the scanned file whose on-disk basename differs from user Name.
	inv = &protocol.Inventory{Hostname: "core", Managed: hostDefaults(l.host.HostID)}
	inv.Managed.Media = []protocol.Media{{
		ID:        queued.ID,
		ClusterID: l.cluster,
		HostID:    l.host.HostID,
		StorageID: l.storage,
		Name:      "Debian_13_Netinst.iso",
		File:      queued.File,
		SizeBytes: 65536,
		Status:    "succeeded",
	}}
	inv.Managed.MediaScannedStorages = []string{l.storage}
	l.seq++
	l.a.report(l.cert, protocol.ReportRequest{
		Version:      protocol.Version,
		Sequence:     l.seq,
		Capabilities: l.caps,
		Inventory:    inv,
	})
	read(t, l.a.call(http.MethodGet, "/api/v1/media", nil, nil, http.StatusOK), &listed)
	if len(listed) != 1 || listed[0].SizeBytes != 65536 {
		t.Fatalf("downloaded ISO metadata did not update cleanly: %+v", listed)
	}

	// A failed import and a later scan of the same ISO share a deterministic ID.
	// The scan must not hit a primary key collision.
	failReq := map[string]any{
		"request_id": "dl-fail-then-copy",
		"storage_id": l.storage,
		"name":       "ubuntu.iso",
		"url":        "https://example.org/ubuntu.iso",
	}
	var failedMedia protocol.Media
	read(t, l.a.call(http.MethodPost, "/api/v1/media/download", failReq, nil, http.StatusCreated), &failedMedia)
	if cmds := l.report().Commands; len(cmds) != 1 {
		t.Fatalf("second download not dispatched: %+v", cmds)
	}
	l.report(protocol.Result{OperationID: failedMedia.OperationID, Status: "failed", Error: "network timeout"})

	// File is now copied onto the share without discarding the failed row first.
	inv.Managed.Media = append(inv.Managed.Media, protocol.Media{
		ID:        failedMedia.ID,
		ClusterID: l.cluster,
		HostID:    l.host.HostID,
		StorageID: l.storage,
		Name:      "ubuntu.iso",
		File:      failedMedia.File,
		SizeBytes: 65536,
		Status:    "succeeded",
	})
	l.seq++
	l.a.report(l.cert, protocol.ReportRequest{
		Version:      protocol.Version,
		Sequence:     l.seq,
		Capabilities: l.caps,
		Inventory:    inv,
	})
	read(t, l.a.call(http.MethodGet, "/api/v1/media", nil, nil, http.StatusOK), &listed)
	if len(listed) != 2 {
		t.Fatalf("directory adoption failed over leftover failed row: %+v", listed)
	}

	// A discovered file supersedes a needs_attention import just like a failed one.
	attnReq := map[string]any{
		"request_id": "dl-interrupted-then-copy",
		"storage_id": l.storage,
		"name":       "fedora.iso",
		"url":        "https://example.org/fedora.iso",
	}
	var interrupted protocol.Media
	read(t, l.a.call(http.MethodPost, "/api/v1/media/download", attnReq, nil, http.StatusCreated), &interrupted)
	if cmds := l.report().Commands; len(cmds) != 1 {
		t.Fatalf("third download not dispatched: %+v", cmds)
	}
	l.report(protocol.Result{OperationID: interrupted.OperationID, Status: "needs_attention", Error: "download interrupted"})
	// A discovered entry that fails validation leaves the interrupted import as it was.
	invalid, managed := *inv, *inv.Managed
	invalid.Managed = &managed
	invalid.Managed.Media = append(slices.Clone(inv.Managed.Media), protocol.Media{
		ID: interrupted.ID, ClusterID: l.cluster, HostID: l.host.HostID, StorageID: l.storage,
		Name: "fedora.iso", File: interrupted.File, SizeBytes: 100, Status: "succeeded",
	})
	l.seq++
	l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &invalid})
	read(t, l.a.call(http.MethodGet, "/api/v1/media", nil, nil, http.StatusOK), &listed)
	if !slices.ContainsFunc(listed, func(m protocol.Media) bool { return m.ID == interrupted.ID && m.Status == "needs_attention" }) {
		t.Fatalf("an invalid discovered entry dropped the interrupted import: %+v", listed)
	}
	inv.Managed.Media = append(inv.Managed.Media, protocol.Media{
		ID:        interrupted.ID,
		ClusterID: l.cluster,
		HostID:    l.host.HostID,
		StorageID: l.storage,
		Name:      "fedora.iso",
		File:      interrupted.File,
		SizeBytes: 65536,
		Status:    "succeeded",
	})
	l.seq++
	l.a.report(l.cert, protocol.ReportRequest{
		Version:      protocol.Version,
		Sequence:     l.seq,
		Capabilities: l.caps,
		Inventory:    inv,
	})
	read(t, l.a.call(http.MethodGet, "/api/v1/media", nil, nil, http.StatusOK), &listed)
	if !slices.ContainsFunc(listed, func(m protocol.Media) bool { return m.ID == interrupted.ID && m.Status == "succeeded" }) {
		t.Fatalf("an ISO discovered over an interrupted import stayed hidden: %+v", listed)
	}
}

func TestDirectoryBackedEjectedFormerMemberCannotRehomeClusterAISO(t *testing.T) {
	l := newJoinLab(t)
	now := time.Now().UTC()
	// l.master is master of cluster A; l.member is still master of its own separate cluster B
	// (identical to a former cluster A member that was ejected into a solo cluster B).
	sharedNFS := protocol.StorageRegistration{
		ID:        "cluster-a-nfs",
		ClusterID: l.master.cluster,
		HostID:    l.master.id,
		Name:      "Cluster A NFS",
		Kind:      protocol.StorageKindNFS,
		Source:    protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "192.0.2.10", Export: "/export/isos"}},
		Capabilities: protocol.StorageCapabilities{
			VMDisk:          true,
			ISO:             true,
			Thin:            true,
			EligibleHostIDs: []string{l.master.id},
		},
		Access:     protocol.StorageAccess{Status: "available", Readable: true, Writable: true, ObservedAt: now},
		Generation: 1,
	}
	isoID := protocol.MediaIDForFile(sharedNFS.ID, "debian-13.iso")
	isoA := protocol.Media{
		ID:        isoID,
		ClusterID: l.master.cluster,
		HostID:    l.master.id,
		StorageID: sharedNFS.ID,
		Name:      "debian-13.iso",
		File:      "debian-13.iso",
		SizeBytes: 65536,
		Status:    "succeeded",
	}

	l.master.inv.Managed.Storage = []protocol.StorageRegistration{sharedNFS}
	l.master.inv.Managed.Media = []protocol.Media{isoA}
	l.master.inv.Managed.MediaScannedStorages = []string{sharedNFS.ID}
	l.send(&l.master, nil)

	// Host B (master of cluster B) still has cluster A's NFS share mounted locally and reports it.
	sharedOnB := sharedNFS
	sharedOnB.ClusterID = l.member.cluster
	sharedOnB.HostID = l.member.id
	isoB := isoA
	isoB.ClusterID = l.member.cluster
	isoB.HostID = l.member.id
	l.member.inv.Managed.Storage = []protocol.StorageRegistration{sharedOnB}
	l.member.inv.Managed.Media = []protocol.Media{isoB}
	l.member.inv.Managed.MediaScannedStorages = []string{sharedNFS.ID}
	l.send(&l.member, nil)

	var listed []protocol.Media
	read(t, l.a.call(http.MethodGet, "/api/v1/media", nil, nil, http.StatusOK), &listed)
	if len(listed) != 1 || listed[0].ClusterID != l.master.cluster || listed[0].HostID != l.master.id {
		t.Fatalf("former member in cluster B re-homed cluster A's ISO: %+v", listed)
	}
}

// A repository its host detached is no longer scanned, so its ISOs leave the library with it.
func TestDetachedRepositoryTakesItsISOsWithIt(t *testing.T) {
	l := newManagedLab(t)
	iso := protocol.Media{ID: protocol.MediaIDForFile(l.storage, "disc.iso"), StorageID: l.storage, Name: "disc.iso", File: "disc.iso", SizeBytes: 40 << 10, Status: "succeeded"}
	report := func(detached bool) {
		t.Helper()
		inv := &protocol.Inventory{Hostname: "core", Managed: hostDefaults(l.host.HostID)}
		if detached {
			for i := range inv.Managed.Storage {
				if inv.Managed.Storage[i].ID == l.storage {
					inv.Managed.Storage[i].Tombstone = true
				}
			}
		} else {
			inv.Managed.Media = []protocol.Media{iso}
		}
		l.seq++
		l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: inv})
	}
	listMedia := func() []protocol.Media {
		var out []protocol.Media
		read(t, l.a.call(http.MethodGet, "/api/v1/media", nil, nil, http.StatusOK), &out)
		return out
	}
	report(false)
	if got := listMedia(); len(got) != 1 {
		t.Fatalf("ISO not adopted: %+v", got)
	}
	report(true)
	if got := listMedia(); len(got) != 0 {
		t.Fatalf("a detached repository's ISO stayed in the library: %+v", got)
	}
}
