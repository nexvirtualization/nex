// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

const ownerRepoID = "repo-local"

// ownerRepository is host's own local repository, attached at root, which keeps a recovery record.
func ownerRepository(host, root string) protocol.StorageRegistration {
	return protocol.StorageRegistration{ID: ownerRepoID, ClusterID: "cluster-1", HostID: host, Name: "Local disk", Kind: protocol.StorageKindLocal, Generation: 1, Path: root,
		Identity:     protocol.StorageIdentity{Local: &protocol.LocalStorageIdentity{FilesystemUUID: "fs-" + host}},
		Capabilities: protocol.StorageCapabilities{VMDisk: true, Thick: true, EligibleHostIDs: []string{host}},
		Access:       protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true}}
}

// ownerRecordLab is a cluster master and members over the cluster's mutual TLS, each member with
// its own local repository whose record it, the owner, writes for the master.
type ownerRecordLab struct {
	*transferLab
	master *Store
	repos  map[string]protocol.StorageRegistration
}

// newOwnerRecordLab attaches each member's repository at the root roots returns for it. Record
// files are the stub's (stubFileRecords) unless the test keeps the real ones.
func newOwnerRecordLab(t *testing.T, members int, roots func(host string) string) *ownerRecordLab {
	t.Helper()
	lab := &ownerRecordLab{transferLab: newTransferLab(t, members), repos: map[string]protocol.StorageRegistration{}}
	lab.master = lab.host("master-1")
	for _, host := range lab.hosts {
		t.Cleanup(func() { clusterStorageManifestRuntimes.Delete(host.dir) })
	}
	if err := os.MkdirAll(filepath.Join(lab.master.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	writeManagedJournal(t, filepath.Join(lab.master.dir, vmhost.JournalDir), "net-lan-op", protocol.Command{OperationID: "net-lan-op", Kind: "network-register",
		Network: &protocol.NetworkRegistration{ID: "net-lan", ClusterID: "cluster-1", HostID: "master-1", Name: "LAN", Kind: "bridge", Source: "br0"}})
	for _, host := range lab.hosts[1:] {
		repo := ownerRepository(host.State.HostID, roots(host.State.HostID))
		writeAppliedClusterStorage(t, host, repo)
		lab.reportRecorded(host.State.HostID, repo)
		lab.repos[host.State.HostID] = repo
	}
	// A temporary directory is not a separate filesystem, so the location skips the system volume check.
	t.Cleanup(vmhost.FileRecoveryBackingForTests())
	setAgentSeam(t, &clusterFileRecordLocation, func(repo protocol.StorageRegistration) (vmhost.FileRecoveryLocation, error) {
		if repo.StorageKind() != protocol.StorageKindLocal || repo.Identity.Local == nil {
			return vmhost.FileRecoveryLocationOf(repo)
		}
		return vmhost.FileRecoveryLocation{ID: repo.ID, Root: repo.Path, Kind: protocol.StorageKindLocal, FilesystemUUID: repo.Identity.Local.FilesystemUUID}, nil
	})
	stubFileAbsent(t, func(string) bool { return false })
	return lab
}

// reportRecorded stores host's last inventory on the master as listing repos among its recorded storage.
func (l *ownerRecordLab) reportRecorded(host string, repos ...protocol.StorageRegistration) {
	l.t.Helper()
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(l.master)
	if err != nil {
		l.t.Fatal(err)
	}
	inventory := state.Inventory[host]
	inventory.HostID, inventory.RecordedStorage = host, repos
	state.Inventory[host] = inventory
	if err := saveClusterVMs(l.master, state); err != nil {
		l.t.Fatal(err)
	}
}

// vm is a stopped VM of member host with its system disk on that host's repository.
func (l *ownerRecordLab) vm(id, host string) clusterVMRecord {
	repo := l.repos[host]
	spec := manifestSpec(id, "cluster-1", host, "net-lan")
	spec.Disks[0].StorageID = repo.ID
	layout := fileLayoutUnder(repo.Path, spec)
	return clusterVMRecord{ClusterID: "cluster-1", VMID: id, HostID: host, State: "stopped", Epoch: 1, Spec: spec, Layout: &layout}
}

func (l *ownerRecordLab) save(records ...clusterVMRecord) {
	l.t.Helper()
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(l.master)
	if err != nil {
		l.t.Fatal(err)
	}
	state.VMs = map[string]clusterVMRecord{}
	for _, record := range records {
		state.VMs[record.VMID] = record
	}
	if err := saveClusterVMs(l.master, state); err != nil {
		l.t.Fatal(err)
	}
}

// stepStatus is the HTTP status host's peer route answers step from with.
func (l *ownerRecordLab) stepStatus(from *Store, host string, step protocol.RecoveryRecordStep) int {
	l.t.Helper()
	client, err := clusterTransferClient(from, l.origin[host], host)
	if err != nil {
		l.t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(step)
	if err != nil {
		l.t.Fatal(err)
	}
	response, err := client.Post(l.origin[host]+clusterRecoveryRecordPath, "application/json", bytes.NewReader(body))
	if err != nil {
		l.t.Fatal(err)
	}
	defer response.Body.Close()
	return response.StatusCode
}

func memberRepositoryRoot(host string) string { return "/srv/" + host + "/vms" }

// The master builds the entry of a VM on a member's local repository, and that member, the
// owner, writes it there: root-relative, reported by the owner, and not written again unchanged.
func TestRecoveryRecordOwnerReceivesTheEntryOfItsRepository(t *testing.T) {
	records := stubFileRecords(t)
	lab := newOwnerRecordLab(t, 1, memberRepositoryRoot)
	member, repo := lab.host("member-1"), lab.repos["member-1"]
	record := lab.vm(manifestVMA, "member-1")
	lab.save(record)

	writeClusterStorageManifests(context.Background(), lab.master)
	stored := records.get(t, repo.Path)
	if stored.Format != vmhost.SharedLVMManifestFormatFiles || stored.Repository.Kind != protocol.StorageKindLocal || stored.Repository.FilesystemUUID != "fs-member-1" {
		t.Fatalf("the owner's record = %+v", stored)
	}
	if got := manifestVMIDs(stored); !slices.Equal(got, []string{manifestVMA}) {
		t.Fatalf("recorded VMs %v, want the member's VM", got)
	}
	if disk := stored.VMs[0].Layout.Disks[0]; !strings.HasPrefix(disk, ownerRepoID+"/nex/vms/") {
		t.Fatalf("the recorded disk %q is not relative to the repository", disk)
	}
	// Only the owner keeps a write outcome for its repository, so its report shows it wrote the record.
	if report := reportedRecoveryManifest(t, member, repo); report.VMs != 1 || report.Error != "" || report.WrittenAt.IsZero() {
		t.Fatalf("the owner reports %+v", report)
	}
	writes := records.count()
	writeClusterStorageManifests(context.Background(), lab.master)
	if again := records.count(); again != writes {
		t.Fatalf("an unchanged record was written again (%d writes, then %d)", writes, again)
	}
}

// A VM change on a member's repository completes only once the owner has its record: while the
// owner does not answer, the change fails naming it, and it completes once the owner answers.
func TestRecoveryRecordGateWaitsForASilentOwner(t *testing.T) {
	records := stubFileRecords(t)
	lab := newOwnerRecordLab(t, 1, memberRepositoryRoot)
	repo := lab.repos["member-1"]
	record := lab.vm(manifestVMA, "member-1")
	lab.save(record)
	ctx := context.Background()
	if err := confirmClusterStorageManifest(ctx, lab.master, manifestVMA, true); err != nil {
		t.Fatal(err)
	}

	record.Autostart = true
	lab.save(record)
	lab.powerOff("member-1")
	err := confirmClusterStorageManifest(ctx, lab.master, manifestVMA, true)
	if name := memberHostName(lab.master, "member-1"); err == nil || !strings.Contains(err.Error(), "host "+name) || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("a change while the owner is silent = %v", err)
	}
	if records.get(t, repo.Path).VMs[0].Autostart {
		t.Fatal("the change reached the owner's record while it was silent")
	}
	lab.powerOn("member-1")
	if err := confirmClusterStorageManifest(ctx, lab.master, manifestVMA, true); err != nil {
		t.Fatalf("the change once the owner answers = %v", err)
	}
	if !records.get(t, repo.Path).VMs[0].Autostart {
		t.Fatal("the completed change is not on the owner's record")
	}
}

// A deleted VM leaves its owner's record before the deletion completes.
func TestRecoveryRecordDeletedVMLeavesTheOwnersRecord(t *testing.T) {
	records := stubFileRecords(t)
	lab := newOwnerRecordLab(t, 1, memberRepositoryRoot)
	repo := lab.repos["member-1"]
	lab.save(lab.vm(manifestVMA, "member-1"), lab.vm(manifestVMB, "member-1"))
	ctx := context.Background()
	writeClusterStorageManifests(ctx, lab.master)
	if got := manifestVMIDs(records.get(t, repo.Path)); len(got) != 2 {
		t.Fatalf("recorded VMs %v", got)
	}

	lab.save(lab.vm(manifestVMB, "member-1"))
	clusterVMMu.Lock()
	state, err := loadClusterVMs(lab.master)
	if err == nil {
		inventory := state.Inventory["member-1"]
		inventory.Deleted = []string{manifestVMA}
		state.Inventory["member-1"] = inventory
		err = saveClusterVMs(lab.master, state)
	}
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := confirmClusterStorageManifest(ctx, lab.master, manifestVMA, true); err != nil {
		t.Fatalf("deleted VM = %v", err)
	}
	if got := manifestVMIDs(records.get(t, repo.Path)); !slices.Equal(got, []string{manifestVMB}) {
		t.Fatalf("recorded VMs after the deletion %v, want only the VM that remains", got)
	}
}

// A VM with a disk on its host's local repository and one on a cluster NFS share is recorded on
// both, by the owner and by the master, under one sequence.
func TestRecoveryRecordMixedVMIsRecordedOnTheOwnerAndTheShare(t *testing.T) {
	records := stubFileRecords(t)
	lab := newOwnerRecordLab(t, 1, memberRepositoryRoot)
	share := fileRecordStorage()
	share.Capabilities.EligibleHostIDs = []string{"master-1", "member-1"}
	writeAppliedClusterStorage(t, lab.master, share)
	record := lab.vm(manifestVMA, "member-1")
	record.Spec.Disks = append(record.Spec.Disks, protocol.VMDisk{StorageID: fileRepoID, Name: "data", SizeGiB: 10, Bus: "virtio"})
	data := fileRepoRoot + "/nex/vms/" + record.Spec.Folder + "/disk-1.qcow2"
	layout := *record.Layout
	layout.Spec = record.Spec
	layout.Disks, layout.DiskChains, layout.Targets = append(layout.Disks, data), append(layout.DiskChains, []string{data}), []string{"vda", "vdb"}
	record.Layout = &layout
	lab.save(record)

	if err := confirmClusterStorageManifest(context.Background(), lab.master, manifestVMA, true); err != nil {
		t.Fatal(err)
	}
	onOwner, onShare := records.get(t, lab.repos["member-1"].Path), records.get(t, fileRepoRoot)
	for name, m := range map[string]vmhost.SharedLVMManifest{"owner's record": onOwner, "share's record": onShare} {
		if len(m.VMs) != 1 || len(m.VMs[0].Repositories) != 2 {
			t.Fatalf("%s = %+v", name, m)
		}
	}
	if !sameJSON(t, onOwner.VMs[0], onShare.VMs[0]) || onOwner.VMs[0].Sequence == 0 {
		t.Fatalf("the two repositories record the VM differently: %+v / %+v", onOwner.VMs[0], onShare.VMs[0])
	}
}

// A write the owner never finished, a torn newest slot, leaves the record it replaced readable.
func TestRecoveryRecordTornWriteOnTheOwnerKeepsThePreviousCopy(t *testing.T) {
	root := t.TempDir()
	lab := newOwnerRecordLab(t, 1, func(string) string { return root })
	member, repo := lab.host("member-1"), lab.repos["member-1"]
	record := lab.vm(manifestVMA, "member-1")
	lab.save(record)
	ctx := context.Background()
	if err := confirmClusterStorageManifest(ctx, lab.master, manifestVMA, true); err != nil {
		t.Fatal(err)
	}
	record.Autostart = true
	lab.save(record)
	if err := confirmClusterStorageManifest(ctx, lab.master, manifestVMA, true); err != nil {
		t.Fatal(err)
	}

	// The second write went to the other slot; cut it short as power loss would.
	newest := filepath.Join(root, vmhost.FileRecoveryDirectory, "record-1.nexrec")
	if err := os.Truncate(newest, 64); err != nil {
		t.Fatal(err)
	}
	reply, err := readOwnedRecoveryRecord(ctx, member, protocol.RecoveryRecordStep{Step: protocol.RecoveryRecordRead, ClusterID: "cluster-1", StorageID: repo.ID, Generation: repo.Generation})
	if err != nil || reply.Status != protocol.RecoveryRecordOK {
		t.Fatalf("the owner's read after a torn write = %+v, %v", reply, err)
	}
	var m vmhost.SharedLVMManifest
	if err := json.Unmarshal(reply.Record, &m); err != nil || len(m.VMs) != 1 || m.VMs[0].Autostart {
		t.Fatalf("the owner read %+v (%v), want the copy before the torn write", m, err)
	}
	if read, err := readClusterRecoveryRecordOf(ctx, lab.master, repo); err != nil || read == nil || read.VMs[0].Autostart {
		t.Fatalf("the master read through the owner %+v, %v", read, err)
	}
}

// The owner writes only the record of a repository it holds, at the generation and identity it
// registered, and only for the master; and only the master answers a claim check.
func TestRecoveryRecordOwnerRefusesAStepItCannotServe(t *testing.T) {
	stubFileRecords(t)
	lab := newOwnerRecordLab(t, 1, memberRepositoryRoot)
	member, repo := lab.host("member-1"), lab.repos["member-1"]
	lab.save(lab.vm(manifestVMA, "member-1"))
	ctx := context.Background()
	writeClusterStorageManifests(ctx, lab.master)
	m, err := readClusterRecoveryRecord(ctx, member, repo)
	if err != nil || m == nil {
		t.Fatalf("the owner's record = %v, %v", m, err)
	}
	encode := func(m vmhost.SharedLVMManifest) json.RawMessage {
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	write := protocol.RecoveryRecordStep{Step: protocol.RecoveryRecordWrite, ClusterID: "cluster-1", StorageID: repo.ID, Generation: repo.Generation, Record: encode(*m)}
	if receipt, err := recoveryRecordWrite(ctx, member, write); err != nil || receipt.VMs != 1 {
		t.Fatalf("the master's write = %+v, %v", receipt, err)
	}

	unknown := write
	unknown.StorageID = "repo-elsewhere"
	stale := write
	stale.Generation = 2
	foreign := *m
	foreign.Repository.FilesystemUUID = "fs-other"
	other := write
	other.Record = encode(foreign)
	for name, c := range map[string]struct {
		step   protocol.RecoveryRecordStep
		want   error
		status int
	}{
		"unknown repository": {unknown, errRecoveryStepNotOwned, http.StatusNotFound},
		"another generation": {stale, errRecoveryStepChanged, http.StatusConflict},
		"another filesystem": {other, errRecoveryStepChanged, http.StatusConflict},
	} {
		if _, err := recoveryRecordWrite(ctx, member, c.step); !errors.Is(err, c.want) {
			t.Fatalf("%s: write = %v, want %v", name, err, c.want)
		}
		if status := lab.stepStatus(lab.master, "member-1", c.step); status != c.status {
			t.Fatalf("%s: the peer route answered %d, want %d", name, status, c.status)
		}
	}
	if status := lab.stepStatus(member, "master-1", write); status != http.StatusForbidden {
		t.Fatalf("a member's write to the master answered %d, want 403", status)
	}
	// A record that breaks the schema is a bad request, not an outage.
	bad := write
	bad.Record = json.RawMessage(`{"format":5,"unknown":true}`)
	if _, err := recoveryRecordWrite(ctx, member, bad); !errors.Is(err, errRecoveryStepInvalid) {
		t.Fatalf("a record that breaks the schema = %v", err)
	}
	if status := lab.stepStatus(lab.master, "member-1", bad); status != http.StatusBadRequest {
		t.Fatalf("a record that breaks the schema answered %d, want 400", status)
	}
	clusterless := *m
	clusterless.ClusterID = ""
	invalid := write
	invalid.Record = encode(clusterless)
	if _, err := recoveryRecordWrite(ctx, member, invalid); !errors.Is(err, errRecoveryStepInvalid) {
		t.Fatalf("a record with no cluster = %v", err)
	}
	if status := lab.stepStatus(lab.master, "member-1", invalid); status != http.StatusBadRequest {
		t.Fatalf("a record with no cluster answered %d, want 400", status)
	}
	claim := protocol.RecoveryRecordStep{Step: protocol.RecoveryClaimCheck, ClusterID: "cluster-1", StorageID: repo.ID, Identity: &repo.Identity}
	if status := lab.stepStatus(lab.master, "member-1", claim); status != http.StatusForbidden {
		t.Fatalf("a claim check sent to a member answered %d, want 403", status)
	}
}

func localBacking(uuid string) protocol.StorageIdentity {
	return protocol.StorageIdentity{Local: &protocol.LocalStorageIdentity{FilesystemUUID: uuid}}
}

func zfsBacking(pool, dataset string) protocol.StorageIdentity {
	return protocol.StorageIdentity{ZFS: &protocol.ZFSStorageIdentity{PoolGUID: pool, DatasetGUID: dataset}}
}

// An import of a local or ZFS repository goes ahead only once no other host that answers still
// reports its ID over the same backing, as the master tells it; a master that cannot be asked
// refuses the import.
func TestRecoveryClaimRefusesWhileAnotherAnsweringHostReportsTheRepository(t *testing.T) {
	stubFileRecords(t)
	lab := newOwnerRecordLab(t, 2, memberRepositoryRoot)
	answers, probeErr := true, error(nil)
	setAgentSeam(t, &clusterRecoveryHostAnswers, func(context.Context, string) (bool, error) { return answers, probeErr })
	ctx := context.Background()
	claim := storageImportClaim(lab.host("member-1"), false)
	other := memberHostName(lab.master, "member-2")
	theirs := lab.repos["member-2"].Identity

	// member-1 imports the filesystem member-2 still reports under that ID.
	if err := claim(ctx, ownerRepoID, theirs); err == nil || !strings.Contains(err.Error(), "host "+other+" still reports") {
		t.Fatalf("an import while %s answers = %v", other, err)
	}
	if err := claim(ctx, ownerRepoID, localBacking("fs-elsewhere")); err != nil {
		t.Fatalf("an import of another filesystem under that ID = %v", err)
	}
	if err := storageImportClaim(lab.master, false)(ctx, ownerRepoID, theirs); err == nil || !strings.Contains(err.Error(), "host "+other) {
		t.Fatalf("the master's own import while %s answers = %v", other, err)
	}
	unchecked := "This storage was last used by host " + other + ". Confirm that host is powered off, then import again."
	answers, probeErr = false, errors.New("the name does not resolve here")
	if err := claim(ctx, ownerRepoID, theirs); err == nil || err.Error() != unchecked {
		t.Fatalf("an import while Core cannot tell whether %s runs = %v", other, err)
	}
	answers, probeErr = false, nil
	// A probe the caller's context cut short says nothing about the host, unlike one that ran.
	cut, cancel := context.WithCancel(ctx)
	cancel()
	if err := storageImportClaim(lab.master, false)(cut, ownerRepoID, theirs); err == nil || !strings.Contains(err.Error(), "host "+other+" still lists it and Core ran out of time") {
		t.Fatalf("an import whose check of %s was cut short = %v", other, err)
	}
	if err := claim(ctx, ownerRepoID, theirs); err != nil {
		t.Fatalf("an import while %s is silent = %v", other, err)
	}
	// A member with no usable cluster address cannot be asked, which is no proof it stopped: the
	// import names it, and goes ahead as for a silent host once it is confirmed powered off, by an
	// earlier recovery or in the import itself.
	setPeerOrigin := func(host, origin string) {
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		state, err := loadClusterPeer(lab.master)
		if err != nil {
			t.Fatal(err)
		}
		for i := range state.Membership.Members {
			if state.Membership.Members[i].HostID == host {
				state.Membership.Members[i].PeerOrigin = origin
			}
		}
		if err := saveClusterPeer(lab.master, state); err != nil {
			t.Fatal(err)
		}
	}
	for _, origin := range []string{"", "https://%zz"} {
		setPeerOrigin("member-2", origin)
		for name, check := range map[string]vmhost.StorageImportClaim{"a member": claim, "the master": storageImportClaim(lab.master, false)} {
			if err := check(ctx, ownerRepoID, theirs); err == nil || err.Error() != unchecked {
				t.Fatalf("an import by %s while %s has the cluster address %q = %v", name, other, origin, err)
			}
		}
		for _, host := range []*Store{lab.host("member-1"), lab.master} {
			if err := storageImportClaim(host, true)(ctx, ownerRepoID, theirs); err != nil {
				t.Fatalf("an import that confirms %s, with the cluster address %q, is powered off = %v", other, origin, err)
			}
		}
		if err := recordClusterHostsPoweredOff(lab.master, []string{"member-2"}); err != nil {
			t.Fatal(err)
		}
		if err := claim(ctx, ownerRepoID, theirs); err != nil {
			t.Fatalf("an import once %s, with the cluster address %q, is confirmed powered off = %v", other, origin, err)
		}
		// The confirmation never outweighs a host that answers.
		setPeerOrigin("member-2", lab.origin["member-2"])
		answers = true
		if err := claim(ctx, ownerRepoID, theirs); err == nil || !strings.Contains(err.Error(), "host "+other+" still reports") {
			t.Fatalf("an import while %s, confirmed powered off, answers = %v", other, err)
		}
		if err := storageImportClaim(lab.host("member-1"), true)(ctx, ownerRepoID, theirs); err == nil || !strings.Contains(err.Error(), "host "+other+" still reports") {
			t.Fatalf("an import that confirms %s is powered off while it answers = %v", other, err)
		}
		answers = false
		if err := clearClusterHostPoweredOff(lab.master, "member-2"); err != nil {
			t.Fatal(err)
		}
	}

	// member-1 is a new installation on member-2's machine: what answers at the old address is itself.
	onMachine := func(host, machine string, reported time.Time) {
		clusterVMMu.Lock()
		defer clusterVMMu.Unlock()
		state, err := loadClusterVMs(lab.master)
		if err != nil {
			t.Fatal(err)
		}
		inventory := state.Inventory[host]
		inventory.HostID, inventory.Machine, inventory.ObservedAt = host, machine, reported
		state.Inventory[host] = inventory
		if err := saveClusterVMs(lab.master, state); err != nil {
			t.Fatal(err)
		}
	}
	answers = true
	onMachine("member-2", "machine-a", time.Now().Add(-time.Hour))
	onMachine("member-1", "machine-a", time.Now())
	if err := claim(ctx, ownerRepoID, theirs); err != nil {
		t.Fatalf("an import of what an earlier installation on this machine used = %v", err)
	}
	onMachine("member-1", "machine-b", time.Now())
	if err := claim(ctx, ownerRepoID, theirs); err == nil || !strings.Contains(err.Error(), "host "+other+" still reports") {
		t.Fatalf("an import of what another machine still reports = %v", err)
	}
	answers = false

	// A cluster-scoped ZFS repository has its ID on every host, over each host's own pool.
	zfs := protocol.StorageRegistration{ID: "repo-zfs", ClusterID: "cluster-1", HostID: "member-2", Name: "Tank", Kind: protocol.StorageKindZFS, Generation: 1, Path: "/tank/vms",
		Identity: zfsBacking("pool-member-2", "dataset-member-2")}
	lab.reportRecorded("member-2", lab.repos["member-2"], zfs)
	answers = true
	if err := claim(ctx, zfs.ID, zfsBacking("pool-member-1", "dataset-member-1")); err != nil {
		t.Fatalf("an import of this host's own pool under the cluster's ZFS ID = %v", err)
	}
	if err := claim(ctx, zfs.ID, zfs.Identity); err == nil || !strings.Contains(err.Error(), "host "+other+" still reports") {
		t.Fatalf("an import of the pool %s still reports = %v", other, err)
	}
	// Before a forced pool import the repository ID is not known yet: the pool's GUID alone decides.
	pool := func(guid string) protocol.StorageIdentity {
		return protocol.StorageIdentity{ZFS: &protocol.ZFSStorageIdentity{PoolGUID: guid}}
	}
	if err := claim(ctx, "", pool("pool-member-2")); err == nil || !strings.Contains(err.Error(), "host "+other+" still reports") {
		t.Fatalf("a forced import of the pool %s still reports = %v", other, err)
	}
	if err := claim(ctx, "", pool("pool-member-1")); err != nil {
		t.Fatalf("a forced import of a pool no other host reports = %v", err)
	}
	lab.reportRecorded("member-2")
	if err := claim(ctx, ownerRepoID, theirs); err != nil {
		t.Fatalf("an import no other host reports = %v", err)
	}

	// The master's own repository under that ID is a claim of the master's, which answers.
	writeAppliedClusterStorage(t, lab.master, ownerRepository("master-1", "/srv/master-1/vms"))
	if err := claim(ctx, ownerRepoID, localBacking("fs-master-1")); err == nil || !strings.Contains(err.Error(), "host "+memberHostName(lab.master, "master-1")) {
		t.Fatalf("an import of the master's repository = %v", err)
	}
	if err := claim(ctx, ownerRepoID, theirs); err != nil {
		t.Fatalf("an import of another filesystem than the master's = %v", err)
	}
	lab.powerOff("master-1")
	if err := claim(ctx, "repo-unclaimed", theirs); err == nil || !strings.Contains(err.Error(), "could not check with the cluster master") {
		t.Fatalf("an import while the master does not answer = %v", err)
	}
}

// A step with a field this host does not know yet is served: hosts tolerate each other's
// additive fields while an update rolls out.
func TestRecoveryStepToleratesAnUnknownField(t *testing.T) {
	stubFileRecords(t)
	lab := newOwnerRecordLab(t, 1, memberRepositoryRoot)
	repo := lab.repos["member-1"]
	client, err := clusterTransferClient(lab.master, lab.origin["member-1"], "member-1")
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	response, err := client.Post(lab.origin["member-1"]+clusterRecoveryRecordPath, "application/json", strings.NewReader(
		`{"step":"`+protocol.RecoveryRecordRead+`","cluster_id":"cluster-1","storage_id":"`+repo.ID+`","generation":1,"added_later":true}`))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("a step with an unknown field answered %d, want 200", response.StatusCode)
	}
}

// While the owner's filesystem is not mounted, its record is unreadable to the master, never
// missing, and the owner still keeps one.
func TestRecoveryRecordOwnerReportsAnUnmountedRepositoryAsUnreadable(t *testing.T) {
	lab := newOwnerRecordLab(t, 1, func(string) string { return t.TempDir() })
	repo := lab.repos["member-1"]
	setAgentSeam(t, &clusterFileRecordLocation, func(protocol.StorageRegistration) (vmhost.FileRecoveryLocation, error) {
		return vmhost.FileRecoveryLocation{}, vmhost.ErrFileRecoveryUnmounted
	})
	if !clusterRecoveryRecorded(repo) {
		t.Error("an unmounted repository keeps no record")
	}
	m, err := readClusterRecoveryRecordOf(context.Background(), lab.master, repo)
	if status := clusterRecoveryRecordStatus(m, err); status != clusterRecoveryRecordUnreadable || !strings.Contains(err.Error(), "not mounted") {
		t.Errorf("read = %s, %v", status, err)
	}
	step := protocol.RecoveryRecordStep{Step: protocol.RecoveryRecordRead, ClusterID: "cluster-1", StorageID: repo.ID, Generation: repo.Generation}
	if status := lab.stepStatus(lab.master, "member-1", step); status != http.StatusServiceUnavailable {
		t.Errorf("read step = %d", status)
	}
}
