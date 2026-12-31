// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
)

// SnapshotGrowthStart identifies a pending master-issued start whose exact
// writer is still live and paused for lack of capacity on a compact head.
type SnapshotGrowthStart struct {
	OperationID string `json:"operation_id"`
	Epoch       uint64 `json:"epoch"`
	SpecSHA256  string `json:"spec_sha256"`
}

type snapshotStartWriter struct {
	SnapshotGrowthStart
	ClusterID, HostID, VMID, Boot string
	DomainID                      int
	Writer, DefinitionSHA256      string
}

type snapshotStartDomain struct {
	ID int `xml:"id,attr"`
	managedDomain
}

func snapshotStartWriterPath(stateDir, id string) string {
	return filepath.Join(stateDir, JournalDir, "snapshot-start-writer-"+id+".witness")
}

func prepareSnapshotStart(stateDir string, raw []byte, id string, needsPermit bool, js []managedJournal) error {
	if !uuidPattern.MatchString(id) {
		return nil
	}
	path := snapshotStartWriterPath(stateDir, id)
	// Every launch invalidates a prior incomplete witness, including launches
	// through paths that do not use a master-bound permit.
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !needsPermit {
		return nil
	}
	// Shared storage has always required this one-use permit.
	admission, err := consumeClusterVMStartPermit(stateDir, id)
	if err != nil {
		return err
	}
	if admission.OperationID == "" || admission.SpecSHA256 == "" || !slices.ContainsFunc(js, func(j managedJournal) bool {
		return j.Command.VM != nil && j.Command.VM.ID == id && j.Command.Kind == "snapshot-create" &&
			j.RecoverySettled && j.Result.Status == "succeeded" && j.Snapshot != nil && j.Snapshot.GrowableVolumes
	}) {
		return nil
	}
	var domain snapshotStartDomain
	if xml.Unmarshal(raw, &domain) != nil || domain.ID <= 0 {
		return nil
	}
	current, err := managedCurrent(js, id)
	// The hook's prelaunch XML must still represent the admitted managed definition.
	if err != nil || validateManagedDefinition(raw, current.Domain, current.Command.VM.USBDevices) != nil ||
		verifyManagedDiskHeads(domain.managedDomain, current.Targets, current.Disks) != nil {
		return nil
	}
	digest, _, err := rehomedSpecDigests(*current.Command.VM)
	if err != nil || digest != admission.SpecSHA256 {
		return nil
	}
	return writeSnapshotStartWriter(path, snapshotStartWriter{
		SnapshotGrowthStart: SnapshotGrowthStart{OperationID: admission.OperationID, Epoch: admission.Epoch, SpecSHA256: digest},
		ClusterID:           admission.ClusterID, HostID: admission.HostID, VMID: id, Boot: admission.BootID, DomainID: domain.ID,
	})
}

func snapshotStartDefinitionDigest(domain managedDomain) (string, error) {
	// managedDomain omits live channel connection state. The current balloon
	// size can also change without changing the configured memory.
	domain.CurrentMemory = nil
	data, err := xml.Marshal(domain)
	if err != nil {
		return "", err
	}
	return snapshotRehomeSHA256(data), nil
}

func writeSnapshotStartWriter(path string, witness snapshotStartWriter) error {
	data, err := json.Marshal(witness)
	if err != nil {
		return err
	}
	return atomicWrite(path, data)
}

// ObserveStorageGuardStarted runs in libvirt's started/begin hook, before the
// start RPC returns. It must read libvirt's native status without calling back
// into the daemon, which still holds the domain job.
func ObserveStorageGuardStarted(stateDir, name string, input io.Reader) error {
	return observeStorageGuardStarted(stateDir, "/run/libvirt/qemu", name, input)
}

func observeStorageGuardStarted(stateDir, statusDir, name string, input io.Reader) error {
	raw, err := io.ReadAll(io.LimitReader(input, (1<<20)+1))
	var domain snapshotStartDomain
	if err != nil || len(raw) > 1<<20 || xml.Unmarshal(raw, &domain) != nil || !uuidPattern.MatchString(domain.UUID) {
		return nil
	}
	path := snapshotStartWriterPath(stateDir, domain.UUID)
	data, err := readSmall(path, 4096)
	var witness snapshotStartWriter
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	boot, err := readKernelBootID()
	if err != nil || json.Unmarshal(data, &witness) != nil || witness.VMID != domain.UUID || witness.Boot != boot ||
		witness.OperationID == "" || witness.SpecSHA256 == "" || witness.Writer != "" || domain.ID <= 0 || witness.DomainID != domain.ID {
		return nil
	}
	witness.Writer, err = nativeSnapshotStartWriter(statusDir, name, domain)
	if err != nil {
		return err
	}
	witness.DefinitionSHA256, err = snapshotStartDefinitionDigest(domain.managedDomain)
	if err != nil {
		return err
	}
	return writeSnapshotStartWriter(path, witness)
}

func nativeSnapshotStartWriter(statusDir, name string, domain snapshotStartDomain) (string, error) {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name || domain.Name != name {
		return "", errors.New("cannot identify the libvirt start domain")
	}
	data, err := readSmall(filepath.Join(statusDir, name+".xml"), 4<<20)
	var status struct {
		XMLName xml.Name            `xml:"domstatus"`
		PID     int                 `xml:"pid,attr"`
		Domain  snapshotStartDomain `xml:"domain"`
	}
	if err != nil || xml.Unmarshal(data, &status) != nil || status.PID <= 0 ||
		status.Domain.ID != domain.ID || status.Domain.UUID != domain.UUID || status.Domain.Name != name {
		return "", errors.New("libvirt start status does not identify the launched VM")
	}
	return snapshotGrowthProcessIdentity(status.PID)
}

// PausedSnapshotStartEvidence runs under the growth reconciler's native
// operations lock. It never treats a generic or operator pause as a start.
func (e *ManagedEngine) PausedSnapshotStartEvidence(ctx context.Context, id, cluster, host string) *SnapshotGrowthStart {
	return e.pausedSnapshotStartEvidence(ctx, id, cluster, host, "/run/libvirt/qemu")
}

func (e *ManagedEngine) pausedSnapshotStartEvidence(ctx context.Context, id, cluster, host, statusDir string) *SnapshotGrowthStart {
	if !uuidPattern.MatchString(id) {
		return nil
	}
	var evidence snapshotStartWriter
	path := snapshotStartWriterPath(filepath.Dir(e.stateDir), id)
	data, err := readSmall(path, 4096)
	if err != nil || json.Unmarshal(data, &evidence) != nil || evidence.ClusterID != cluster ||
		evidence.HostID != host || evidence.VMID != id || evidence.OperationID == "" || evidence.Epoch == 0 ||
		evidence.DomainID <= 0 || (evidence.Writer == "") != (evidence.DefinitionSHA256 == "") {
		return nil
	}
	boot, err := readKernelBootID()
	if err != nil || boot != evidence.Boot {
		return nil
	}
	js, err := e.journals()
	if err != nil {
		return nil
	}
	current, err := managedCurrent(js, id)
	if err != nil || current.Command.VM.ClusterID != cluster || current.Command.VM.HostID != host {
		return nil
	}
	spec, _, err := rehomedSpecDigests(*current.Command.VM)
	if err != nil || spec != evidence.SpecSHA256 {
		return nil
	}
	binding, err := snapshotGrowthObserve(ctx, js, *current.Command.VM)
	if err != nil || binding.Path == "" {
		return nil
	}
	var domain snapshotStartDomain
	if xml.Unmarshal(binding.liveXML, &domain) != nil || domain.UUID != id || domain.ID != evidence.DomainID ||
		verifyManagedDiskHeads(domain.managedDomain, current.Targets, current.Disks) != nil {
		return nil
	}
	if evidence.Writer == "" {
		// Prepare consumes the permit and replaces the witness on every launch.
		// Libvirt saves its own domain ID and PID before invoking started. If
		// that hook missed its write, compare libvirt's process with QMP below.
		var expected managedDomain
		if xml.Unmarshal(current.Domain, &expected) != nil {
			return nil
		}
		expected.CurrentMemory = nil // Live balloon size can change after launch.
		if validateManagedDomain(binding.liveXML, domain.managedDomain, expected, current.Command.VM.USBDevices) != nil {
			return nil
		}
		evidence.Writer, err = nativeSnapshotStartWriter(statusDir, domain.Name, domain)
	} else {
		var digest string
		digest, err = snapshotStartDefinitionDigest(domain.managedDomain)
		if digest != evidence.DefinitionSHA256 {
			return nil
		}
	}
	if err != nil {
		return nil
	}
	runtime, err := snapshotGrowthRuntime(ctx, id)
	if err != nil {
		return nil
	}
	writer, err := snapshotGrowthWriter(runtime)
	if err != nil || writer != evidence.Writer {
		return nil
	}
	// A simultaneous prepare or started hook invalidates this observation.
	currentWitness, err := readSmall(path, 4096)
	if err != nil || !bytes.Equal(data, currentWitness) {
		return nil
	}
	return &evidence.SnapshotGrowthStart
}
