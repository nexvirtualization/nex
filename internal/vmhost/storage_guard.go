// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type clusterVMStartPermit struct {
	ClusterID   string `json:"cluster_id"`
	HostID      string `json:"host_id"`
	VMID        string `json:"vm_id"`
	Permit      string `json:"permit"`
	Epoch       uint64 `json:"epoch"`
	BootID      string `json:"boot_id"`
	OperationID string `json:"operation_id,omitempty"`
	SpecSHA256  string `json:"spec_sha256,omitempty"`
}

func clusterVMStartPermitPath(stateDir, vmID string) string {
	return filepath.Join(stateDir, "cluster/vm-permits", vmID+".json")
}
func clusterVMAdmissionPath(stateDir, vmID string) string {
	return filepath.Join(stateDir, "cluster/vm-admissions", vmID+".json")
}

// clusterVMStartsPending are the start permits, by path, whose start this process has begun and not
// finished. A VM being started still reads as shut off, so that state is no reason to drop them.
var (
	clusterVMStartPermitMu sync.Mutex
	clusterVMStartsPending = map[string]bool{}
)

// WriteClusterVMStartPermit is called only after the cluster master durably admits this
// host's start.  The hook consumes it once, so a direct libvirt/autostart attempt
// cannot reuse an old admission.
func WriteClusterVMStartPermit(stateDir, vmID, permit string) error {
	return WriteClusterVMStartPermitAdmission(stateDir, "local", "local", vmID, 1, permit)
}

// WriteClusterVMStartPermitAdmission persists the exact master-issued execution
// epoch alongside the one-use permit.  It is private Core state, not a
// libvirt or client supplied token.
func WriteClusterVMStartPermitAdmission(stateDir, clusterID, hostID, vmID string, epoch uint64, permit string) error {
	return writeClusterVMStartPermitAdmission(stateDir, clusterID, hostID, vmID, epoch, permit, "", "")
}

// WriteBoundClusterVMStartPermitAdmission binds the permit to its operation and definition.
func WriteBoundClusterVMStartPermitAdmission(stateDir string, vm protocol.VMCreateSpec, epoch uint64, permit, operationID string) error {
	if operationID == "" {
		return errors.New("missing VM start operation ID")
	}
	digest, _, err := rehomedSpecDigests(vm)
	if err != nil {
		return err
	}
	return writeClusterVMStartPermitAdmission(stateDir, vm.ClusterID, vm.HostID, vm.ID, epoch, permit, operationID, digest)
}

func writeClusterVMStartPermitAdmission(stateDir, clusterID, hostID, vmID string, epoch uint64, permit, operationID, digest string) error {
	if clusterID == "" || hostID == "" || !uuidPattern.MatchString(vmID) || epoch == 0 || len(permit) != 64 {
		return errors.New("invalid cluster VM start permit")
	}
	dir := filepath.Join(stateDir, "cluster/vm-permits")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return err
	}
	bootID, err := readKernelBootID()
	if err != nil {
		return err
	}
	b, err := json.Marshal(clusterVMStartPermit{ClusterID: clusterID, HostID: hostID, VMID: vmID, Permit: permit, Epoch: epoch, BootID: bootID, OperationID: operationID, SpecSHA256: digest})
	if err != nil {
		return err
	}
	admissionDir := filepath.Join(stateDir, "cluster/vm-admissions")
	if err := os.MkdirAll(admissionDir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(admissionDir, 0700); err != nil {
		return err
	}
	path := clusterVMStartPermitPath(stateDir, vmID)
	clusterVMStartPermitMu.Lock()
	defer clusterVMStartPermitMu.Unlock()
	clusterVMStartsPending[path] = true
	// Write the durable current admission before making its consumable permit
	// visible.  A crash between these writes fails closed: an older permit cannot
	// match the newer epoch record.
	err = atomicWrite(clusterVMAdmissionPath(stateDir, vmID), b)
	if err == nil {
		err = atomicWrite(path, b)
	}
	if err != nil {
		_ = removeClusterVMStartPermit(stateDir, vmID)
	}
	return err
}

// RemoveClusterVMStartPermit ends a start: whether or not libvirt used its permit, nothing may use
// it later.
func RemoveClusterVMStartPermit(stateDir, vmID string) error {
	clusterVMStartPermitMu.Lock()
	defer clusterVMStartPermitMu.Unlock()
	return removeClusterVMStartPermit(stateDir, vmID)
}

// RemoveLeftoverClusterVMStartPermit removes the permit of a VM seen shut off, unless a start this
// process is running still has to use it.
func RemoveLeftoverClusterVMStartPermit(stateDir, vmID string) error {
	clusterVMStartPermitMu.Lock()
	defer clusterVMStartPermitMu.Unlock()
	if clusterVMStartsPending[clusterVMStartPermitPath(stateDir, vmID)] {
		return nil
	}
	return removeClusterVMStartPermit(stateDir, vmID)
}

func removeClusterVMStartPermit(stateDir, vmID string) error {
	if !uuidPattern.MatchString(vmID) {
		return errors.New("invalid cluster VM identity")
	}
	path := clusterVMStartPermitPath(stateDir, vmID)
	delete(clusterVMStartsPending, path)
	err := os.Remove(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	err = os.Remove(clusterVMAdmissionPath(stateDir, vmID))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
func consumeClusterVMStartPermit(stateDir, vmID string) (clusterVMStartPermit, error) {
	path := clusterVMStartPermitPath(stateDir, vmID)
	claimed := path + ".claimed"
	// rename is atomic: concurrent libvirt prepare hooks cannot both consume one permit.
	if err := os.Rename(path, claimed); err != nil {
		return clusterVMStartPermit{}, errors.New("start this shared-storage VM through Nex Core")
	}
	defer os.Remove(claimed)
	b, err := os.ReadFile(claimed)
	if err != nil {
		return clusterVMStartPermit{}, errors.New("start this shared-storage VM through Nex Core")
	}
	var p clusterVMStartPermit
	bootID, bootErr := readKernelBootID()
	if json.Unmarshal(b, &p) != nil || p.ClusterID == "" || p.HostID == "" || p.VMID != vmID || p.Epoch == 0 || len(p.Permit) != 64 || bootErr != nil || p.BootID != bootID {
		return clusterVMStartPermit{}, errors.New("the start permission for this shared-storage VM is invalid; start it through Nex Core")
	}
	current, err := os.ReadFile(clusterVMAdmissionPath(stateDir, vmID))
	if err != nil {
		return clusterVMStartPermit{}, errors.New("cannot read the start permission for this shared-storage VM")
	}
	var admission clusterVMStartPermit
	if json.Unmarshal(current, &admission) != nil || admission != p {
		return clusterVMStartPermit{}, errors.New("the start permission for this shared-storage VM is out of date; start it again")
	}
	return p, nil
}

const clusterStateJSONLimit = 1 << 22
const clusterReplicaFileName = "cluster/replica.json"

type clusterReplicaRecord struct {
	Replica  protocol.ClusterAuthorityReplica `json:"replica"`
	Verified bool                             `json:"verified"`
}

func readClusterStateFile(stateDir, name string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil || len(b) > clusterStateJSONLimit {
		return nil, errors.New("unreadable")
	}
	return b, nil
}

// clusterHostRestricted reads this Core's own durable cluster authority state and refuses a
// shared-storage VM start while this host is restricted. It is deliberately a read of the
// one record that decides it, not a copy kept for this hook: a mirror could be stale in
// exactly the direction that starts a second writer. A record that cannot be read at all
// fails closed; a host that is in no cluster has no record and is unaffected.
func clusterHostRestricted(stateDir string) error {
	b, err := readClusterStateFile(stateDir, "cluster/peer.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("cannot start the VM: this host's cluster record cannot be read")
	}
	var state struct {
		Restricted *struct{ Reason string }
	}
	if json.Unmarshal(b, &state) != nil {
		return errors.New("cannot start the VM: this host's cluster record cannot be read")
	}
	if state.Restricted == nil {
		return nil
	}
	reason := strings.TrimSpace(state.Restricted.Reason)
	if len(reason) > 200 || strings.ContainsAny(reason, "\r\n\x00") {
		reason = ""
	}
	if reason == "" {
		reason = "this host cannot establish its cluster's current authority"
	}
	return errors.New("cannot start VMs while this host is restricted: " + reason)
}

// clusterHostDrainMembership answers with the freshest membership this host can read for a
// maintenance check. On the master that is its own cluster/peer.json record. On a member it is
// the verified authority replica when one is present: the member's own membership copy is
// written at join and never again, so the drain flag in it is stale.
func clusterHostDrainMembership(stateDir, hostID string, own protocol.ClusterMembership) protocol.ClusterMembership {
	if own.MasterHostID == hostID {
		return own
	}
	b, err := readClusterStateFile(stateDir, clusterReplicaFileName)
	if errors.Is(err, os.ErrNotExist) || err != nil {
		return own
	}
	var record clusterReplicaRecord
	if json.Unmarshal(b, &record) != nil || !record.Verified {
		return own
	}
	replica := record.Replica.Membership
	if replica.ClusterID != own.ClusterID || replica.MasterHostID != own.MasterHostID || replica.Valid() != nil {
		return own
	}
	return replica
}

// readHostIdentity streams host_id from Core's state.json without bounding the
// whole file by clusterStateJSONLimit: state.json carries the full command
// journal, which legitimately grows past 4 MiB on busy cluster masters.
func readHostIdentity(stateDir string) (string, error) {
	f, err := os.Open(filepath.Join(stateDir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	var identity *struct {
		HostID string `json:"host_id"`
	}
	dec := json.NewDecoder(f)
	if err := dec.Decode(&identity); err != nil || identity == nil {
		return "", errors.New("invalid host identity record")
	}
	var trailing any
	if !errors.Is(dec.Decode(&trailing), io.EOF) {
		return "", errors.New("unexpected trailing data")
	}
	return identity.HostID, nil
}

// clusterHostDrained blocks libvirt autostart and direct virsh starts during
// maintenance. This is the only check that runs before Core's agent starts.
//
// state.json identifies the host. cluster/peer.json is authoritative on the master,
// including single-host clusters. Members write it only at join, so also consult
// a verified cluster/replica.json for the same cluster. Unclustered hosts are unaffected.
func clusterHostDrained(stateDir string) error {
	hostID, err := readHostIdentity(stateDir)
	if err != nil {
		return errors.New("cannot start the VM: this host's identity record cannot be read")
	}
	if hostID == "" {
		return nil
	}
	unreadable := errors.New("cannot start the VM: this host's cluster membership record cannot be read")
	b, err := readClusterStateFile(stateDir, "cluster/peer.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return unreadable
	}
	var state struct {
		Membership protocol.ClusterMembership
	}
	if json.Unmarshal(b, &state) != nil || state.Membership.Valid() != nil {
		return unreadable
	}
	membership := clusterHostDrainMembership(stateDir, hostID, state.Membership)
	for _, member := range membership.Members {
		if member.HostID == hostID && member.Maintenance {
			return errors.New("cannot start VMs while this host is in maintenance mode; take it out of maintenance first")
		}
	}
	return nil
}

// StorageGuard checks libvirt's prepare/begin XML without calling libvirt or taking
// the managed mutation lock: libvirt invokes it while the initiating operation
// already holds that lock. It never mounts, logs in, or repairs a repository.
func StorageGuard(ctx context.Context, stateDir string, input io.Reader) error {
	return storageGuard(ctx, stateDir, input, func(ctx context.Context, s protocol.StorageRegistration) error {
		a, err := storageInspect(ctx, s)
		if err != nil {
			return err
		}
		return storageVerify(ctx, s, a)
	})
}

func storageGuard(ctx context.Context, stateDir string, input io.Reader, verify func(context.Context, protocol.StorageRegistration) error) error {
	b, err := io.ReadAll(io.LimitReader(input, (1<<20)+1))
	if err != nil || len(b) > 1<<20 {
		return errors.New("storage startup XML is unavailable or exceeds 1 MiB")
	}
	var domain domainXML
	if err := xml.Unmarshal(b, &domain); err != nil || domain.XMLName.Local != "domain" {
		return errors.New("invalid storage startup domain XML")
	}
	// A drained host starts no managed guest, whatever asked for it. The gate runs before
	// repository work: local-storage guests never reach the shared-storage permit gate below,
	// and they are exactly the ones libvirt brings back after a reboot.
	managed := hasManagedDisk(domain)
	if managed {
		if err := clusterHostDrained(stateDir); err != nil {
			return err
		}
	}
	js, err := NewManaged(filepath.Join(stateDir, JournalDir)).journals()
	if err != nil {
		if os.IsNotExist(err) && !managed {
			return nil // A fresh host can still boot its independent Controller appliance.
		}
		return errors.New("cannot start the VM: Core's storage records cannot be read")
	}
	shared := usesClusterSharedDisk(domain, js)
	err = checkStorageStartup(ctx, domain, js, verify)
	// A restricted host starts no guest another host could also start, and says so whatever
	// the repository check found; its local guests conflict with no one, so they start. A
	// private-network NIC makes a guest shared, as the agent's admission treats it.
	if shared || managed && usesPrivateNetwork(domain, js) {
		if err := clusterHostRestricted(stateDir); err != nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	if err = tpmStartupMounted(b, domain.UUID, js, managed); err != nil {
		return err
	}
	if err := prepareSnapshotStart(stateDir, b, domain.UUID, shared && managed, js); err != nil {
		return err
	}
	if managed {
		for _, disk := range domain.Devices.Disks {
			switch {
			case disk.Type == "block" && disk.Source.Dev != "":
				if err := checkManagedVolume(disk.Source.Dev); err != nil {
					return err
				}
			case disk.Source.File != "":
				if err := startupDiskFile(disk.Source.File); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// tpmStartupMounted refuses to start a TPM VM whose TPM container is not mounted where libvirt
// keeps its TPM state, which libvirt would otherwise fill with a new, empty TPM. A VM with a
// managed disk this host has not recorded yet (an incoming live migration) needs a container
// mounted there too; a recorded VM without one is diskless and keeps libvirt's own state.
func tpmStartupMounted(raw []byte, vmID string, js []managedJournal, managed bool) error {
	var d struct {
		TPM []struct{} `xml:"devices>tpm"`
	}
	if xml.Unmarshal(raw, &d) != nil || len(d.TPM) == 0 {
		return nil
	}
	container := vmTPMContainer(js, vmID)
	if container == "" {
		if _, err := managedCurrent(js, vmID); err == nil || !managed {
			return nil
		}
	}
	source, err := tpmMountSource(tpmStateDir(vmID))
	if err != nil {
		return err
	}
	if source == "" || container != "" && source != tpmMountName(container) {
		return errors.New("cannot start the VM: its TPM storage is not mounted on this host; start the VM through Nex Core")
	}
	return nil
}

func startupDiskFile(path string) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil || real != path {
		return errors.New("cannot start the VM: a disk is missing or replaced by a symlink")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("cannot start the VM: a disk is not a regular file")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		return errors.New("cannot start the VM: a disk file has hard links")
	}
	return nil
}

// startupDiskSource is a disk's image: its file, or the device of a block disk.
func startupDiskSource(disk diskXML) string {
	if disk.Type == "block" {
		return disk.Source.Dev
	}
	return disk.Source.File
}

func hasManagedDisk(d domainXML) bool {
	for _, disk := range d.Devices.Disks {
		if _, _, volume := lvmVolumeOf(disk.Source.Dev); strings.Contains(disk.Source.File, "/"+protocol.NexShareVMsDir+"/") || disk.Type == "block" && volume {
			return true
		}
	}
	return false
}

// usesClusterSharedDisk reports whether any writable VM disk (everything except read-only
// CD-ROM media) sits on a cluster-shared repository, matching the agent's shared-VM admission
// check. Read-only ISOs on shared NFS/SMB storage are still verified by checkStorageStartup,
// but they do not make a local-disk guest require a shared execution permit or conflict across
// hosts.
func usesClusterSharedDisk(d domainXML, js []managedJournal) bool {
	repositories := storageProjection(js)
	for _, disk := range d.Devices.Disks {
		if disk.Device == "cdrom" && disk.Readonly != nil {
			continue
		}
		for _, path := range []string{disk.Source.File, disk.Source.Dev} {
			if path == "" {
				continue
			}
			if s, err := storageStartupRepository(path, repositories); err == nil && protocol.IsClusterSharedStorage(s) {
				return true
			}
		}
	}
	return false
}

func usesPrivateNetwork(d domainXML, js []managedJournal) bool {
	for _, n := range networkProjection(js) {
		if n.Kind == "private" && !n.Tombstone && n.Source != "" && slices.ContainsFunc(d.Devices.Interfaces, func(i interfaceXML) bool { return i.Source.Bridge == n.Source }) {
			return true
		}
	}
	return false
}

func checkStorageStartup(ctx context.Context, d domainXML, js []managedJournal, verify func(context.Context, protocol.StorageRegistration) error) error {
	managed := hasManagedDisk(d)
	for _, j := range js {
		if j.Command.VM != nil && j.Command.VM.ID == d.UUID {
			managed = true
		}
	}
	if managed && !uuidPattern.MatchString(d.UUID) {
		return errors.New("cannot start the VM: its ID is invalid")
	}
	if managed {
		if err := recoveryVMReservationRefusal(js, d.UUID, ""); err != nil {
			return err
		}
	}
	repositories := storageProjection(js)
	checked := map[string]bool{}
	for _, disk := range d.Devices.Disks {
		if !managed {
			continue // This hook does not change ownership of unrelated guests.
		}
		device := disk.Device
		if device == "" {
			device = "disk" // Libvirt defaults an omitted <disk device=...> attribute to "disk".
		}
		if device != "disk" && device != "cdrom" {
			return errors.New("cannot start the VM: it has a storage device that is not a disk or CD drive")
		}
		path := startupDiskSource(disk)
		if path == "" && device == "cdrom" {
			continue
		}
		// A disk is a file on a filesystem repository, or a block device only when it is a VM
		// volume on shared LVM.
		block := disk.Type == "block" && device == "disk"
		if (disk.Type != "file" && !block) || !filepath.IsAbs(path) || filepath.Clean(path) != path || (!block && disk.Source.Dev != "") || (block && disk.Source.File != "") || disk.Source.Protocol != "" {
			return errors.New("cannot start the VM: a disk is not on registered file storage or shared LVM")
		}
		s, err := storageStartupRepository(path, repositories)
		if err != nil {
			return err
		}
		if block != (sharedLVMVolumeGroup(s) != "") {
			return errors.New("cannot start the VM: a disk's type does not match its storage")
		}
		if device == "disk" && !managedVMOwns(s, storageRegistrationPath(s), d.UUID, path) {
			return errors.New("cannot start the VM: a disk belongs to another VM")
		}
		if !checked[s.ID] {
			if err := verify(ctx, s); err != nil {
				return errors.New("cannot start the VM: its storage is unavailable or was replaced")
			}
			checked[s.ID] = true
		}
	}
	return nil
}

// storageStartupRepository assigns a path to its most specific registered root.
// Nested local registrations are valid, so a broad default registration must not
// claim a VM disk stored in a nested repository.
func storageStartupRepository(path string, repositories map[string]protocol.StorageRegistration) (protocol.StorageRegistration, error) {
	var selected protocol.StorageRegistration
	selectedRoot := ""
	ambiguous := false
	for _, s := range repositories {
		root := storageRegistrationPath(s)
		if !strings.HasPrefix(path, root+string(filepath.Separator)) {
			continue
		}
		if selectedRoot == "" || len(root) > len(selectedRoot) {
			selected, selectedRoot, ambiguous = s, root, false
			continue
		}
		if len(root) == len(selectedRoot) && s.ID != selected.ID {
			ambiguous = true
		}
	}
	if selectedRoot == "" {
		return protocol.StorageRegistration{}, errors.New("cannot start the VM: a disk's storage is missing or detached")
	}
	if ambiguous {
		return protocol.StorageRegistration{}, errors.New("cannot start the VM: Core cannot tell which storage holds a disk")
	}
	return selected, nil
}
