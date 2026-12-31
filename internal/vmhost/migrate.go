// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// A VM moves between cluster hosts with its managed journal: the old owner exports the current
// disk layout its journal records, the new owner records the same guest on the same shared
// disks under one journal entry of its own, and the old owner archives its entries once the
// cluster master has moved the VM's ownership. Disks never move; only the definition does.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// MigrationLayout is a VM's current disk layout as its owner's managed journal records it. It
// is what a new owner needs to define the same guest on the same shared disks. NVRAM is the
// UEFI variable store the owner's libvirt definition uses, when the owner observed it. TPM is
// the TPM container holding the VM's TPM state beside its first disk. LocalFirmware marks a move
// that copies the first disk and carries the VM's NVRAM and TPM state with it as files
// (InstallMigrationFirmware installs them beside the target disk; a running guest's TPM state
// arrives in the migration stream).
type MigrationLayout struct {
	Spec          protocol.VMCreateSpec `json:"spec"`
	NICPlacements []NICPlacement        `json:"nic_placements,omitempty"`
	GuestTiming   *GuestTiming          `json:"guest_timing,omitempty"`
	Disks         []string              `json:"disks"`
	DiskChains    [][]string            `json:"disk_chains"`
	Targets       []string              `json:"targets"`
	MediaTarget   string                `json:"media_target"`
	DriversTarget string                `json:"drivers_target"`
	NVRAM         string                `json:"nvram,omitempty"`
	TPM           string                `json:"tpm,omitempty"`
	LocalFirmware bool                  `json:"local_firmware,omitempty"`
	// Retained are files the VM keeps beside its disks: a pivoted orphan snapshot delete leaves
	// the layer it did not merge, so the VM's new host records it as retained.
	Retained []MigrationRetained `json:"retained,omitempty"`
}

// ValidateGuestTiming refuses unknown Windows timing rather than applying today's defaults.
func (layout MigrationLayout) ValidateGuestTiming() error {
	if layout.Spec.GuestOS != "windows" && layout.GuestTiming == nil {
		return nil
	}
	if layout.GuestTiming == nil {
		return errors.New("Windows VM " + layout.Spec.ID + " has no observed guest timing profile; refresh its owner layout before moving or recovering it")
	}
	return layout.GuestTiming.Valid()
}

// MigrationRetained is a file a VM keeps beside its disks and the registered storage it lies on.
type MigrationRetained struct {
	Path      string `json:"path"`
	StorageID string `json:"storage_id"`
}

const migrationJournalPrefix = "migrate-in-"

// MigrationJournalID is the journal operation under which a moved-in VM is recorded, derived
// from the cluster move's operation so a retried step finds its own entry.
func MigrationJournalID(operationID string) string {
	sum := sha256.Sum256([]byte(operationID))
	return migrationJournalPrefix + hex.EncodeToString(sum[:20])
}

// IsMigrationJournalID reports a journal operation recorded for a VM moved here; it is a step of
// the master's cluster-migrate operation, never an operation of its own.
func IsMigrationJournalID(id string) bool { return strings.HasPrefix(id, migrationJournalPrefix) }

func migrationArchiveDir(stateDir, operationID string) string {
	sum := sha256.Sum256([]byte(operationID))
	return filepath.Join(stateDir, "migrated-"+hex.EncodeToString(sum[:20]))
}

func (e *ManagedEngine) checkMigrationTargetActive(id string) error {
	if !IsMigrationJournalID(id) {
		return nil
	}
	_, err := os.Stat(filepath.Join(e.stateDir, "migrated-"+strings.TrimPrefix(id, migrationJournalPrefix)))
	if err == nil {
		return errors.New("VM move was abandoned on this host")
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// migrationJournalVM names the VM a journal entry belongs to, or "" for a cluster resource.
func migrationJournalVM(c protocol.Command) string {
	switch {
	case c.VM != nil:
		return c.VM.ID
	case c.Power != nil:
		return c.Power.VMID
	case c.Delete != nil:
		return c.Delete.VMID
	case c.VMMedia != nil:
		return c.VMMedia.VMID
	case c.DiskDetach != nil:
		return c.DiskDetach.VMID
	case c.DiskAttach != nil:
		return c.DiskAttach.VMID
	case c.ReleaseRetained != nil:
		return c.ReleaseRetained.VMID
	}
	return ""
}

// snapshotPreReservation reports a snapshot journal that has not received a master reservation
// yet (preflight or local-intent). No native libvirt or disk effect can exist before the
// reservation is saved, so reporting the VM's pre-snapshot layout for cluster inventory is safe
// and lets a pending reservation's recovery manifest settle instead of deadlocking.
func snapshotPreReservation(j managedJournal) bool {
	return (j.Command.Kind == "snapshot-create" || j.Command.Kind == "snapshot-revert" || j.Command.Kind == "snapshot-delete") &&
		!j.RecoverySettled && j.RecoveryReservation == nil &&
		(j.RecoveryStage == "preflight" || j.RecoveryStage == "local-intent")
}

// MigrationLayout reads vmID's current layout from this host's journal. It refuses while an
// operation on the VM is unresolved here, because its result could still change the layout,
// except settlingOp, a snapshot operation awaiting the master's settlement: the layout is then
// the one that settlement records. observeNVRAM also reads the variable store from the
// persistent libvirt definition. With a MigrationLayoutBlockedError the layout, when it could be
// read, is still the VM's own; it names only those retained originals an import recorded with it.
func (e *ManagedEngine) MigrationLayout(ctx context.Context, vmID string, observeNVRAM bool, settlingOp string) (MigrationLayout, error) {
	return e.migrationLayout(ctx, vmID, observeNVRAM, settlingOp, false)
}

// InventoryLayout is MigrationLayout for cluster VM inventory: a pre-reservation snapshot journal
// cannot have changed the VM's layout yet, so skipping it lets inventory refresh the layout a
// pending reservation needs to settle its recovery manifest.
func (e *ManagedEngine) InventoryLayout(ctx context.Context, vmID string) (MigrationLayout, error) {
	return e.migrationLayout(ctx, vmID, true, "", true)
}

func (e *ManagedEngine) migrationLayout(ctx context.Context, vmID string, observeNVRAM bool, settlingOp string, allowPreReservation bool) (MigrationLayout, error) {
	if !uuidPattern.MatchString(vmID) {
		return MigrationLayout{}, errors.New("invalid VM identity")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return MigrationLayout{}, err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return MigrationLayout{}, err
	}
	if managedDeletedVMs(js)[vmID] {
		return MigrationLayout{}, errors.New("VM " + vmID + " is not defined on this host")
	}
	for i, j := range js {
		if migrationJournalVM(j.Command) != vmID || j.Result.Status != "pending" && j.Result.Status != "needs_attention" {
			continue
		}
		if settlingOp != "" && j.Command.OperationID == settlingOp && snapshotAwaitsSettlement(j) {
			markSnapshotSettled(&js[i])
			continue
		}
		if allowPreReservation && snapshotPreReservation(j) {
			continue
		}
		return MigrationLayout{}, errors.New("VM " + vmID + " has an unresolved operation on this host; wait for it to finish")
	}
	cur, err := managedCurrent(js, vmID)
	if err != nil {
		return MigrationLayout{}, err
	}
	carried, blocked := migrationRetainedResources(js, cur)
	if blocked != nil && !errors.As(blocked, new(*MigrationLayoutBlockedError)) {
		return MigrationLayout{}, blocked
	}
	layout, err := migrationLayoutOf(ctx, js, cur, observeNVRAM)
	if err == nil {
		layout.Retained = carried
	}
	return layout, cmp.Or(blocked, err)
}

// migrationLayoutOf is the layout of cur, the VM's current definition, whatever originals it retains.
func migrationLayoutOf(ctx context.Context, js []managedJournal, cur managedJournal, observeNVRAM bool) (MigrationLayout, error) {
	vmID := cur.Command.VM.ID
	chains, err := managedDiskChains(cur)
	if err != nil || len(cur.Disks) != len(cur.Command.VM.Disks) || len(chains) != len(cur.Disks) {
		return MigrationLayout{}, errors.New("VM " + vmID + " disk layout is incomplete on this host; inspect the managed journal")
	}
	layout := MigrationLayout{
		Spec: *cur.Command.VM, Disks: append([]string(nil), cur.Disks...), DiskChains: chains,
		Targets: append([]string(nil), cur.Targets...), MediaTarget: cur.MediaTarget, DriversTarget: cur.DriversTarget,
		TPM: vmTPMContainer(js, vmID),
	}
	var journalDomain managedDomain
	journalTimingKnown := len(cur.Domain) != 0 && xml.Unmarshal(cur.Domain, &journalDomain) == nil && journalDomain.UUID == vmID
	if layout.Spec.GuestOS == "windows" && !observeNVRAM && !journalTimingKnown {
		return MigrationLayout{}, errors.New("Windows VM " + vmID + " journal timing cannot be read; refresh its owner layout before moving it")
	}
	if journalTimingKnown && (layout.Spec.GuestOS == "windows" || journalDomain.Features.HyperV != nil) {
		layout.GuestTiming = guestTimingFromDomain(journalDomain)
	}
	observeTiming := observeNVRAM && (layout.Spec.GuestOS == "windows" || layout.GuestTiming != nil)
	hasNICIdentity := slices.ContainsFunc(layout.Spec.NICs, func(n protocol.VMNIC) bool { return n.ID != "" })
	if (observeNVRAM && layout.Spec.Boot.Firmware == "uefi") || hasNICIdentity || observeTiming {
		raw, err := managedVirsh(ctx, "dumpxml", vmID, "--inactive")
		var domain managedDomain
		if err != nil || xml.Unmarshal(raw, &domain) != nil {
			return MigrationLayout{}, errors.New("VM " + vmID + " native definition cannot be read on this host")
		}
		observeTiming = observeNVRAM && (observeTiming || domain.Features.HyperV != nil)
		if observeTiming {
			if domain.UUID != vmID {
				return MigrationLayout{}, errors.New("VM native timing profile has the wrong identity")
			}
			layout.GuestTiming = guestTimingFromDomain(domain)
		}
		if observeNVRAM && layout.Spec.Boot.Firmware == "uefi" {
			layout.NVRAM = domain.OS.NVRAM.location()
			// A store kept in the VM directory on file storage is created by the VM's first start. Until
			// then the layout names none, so a recovery record never points at a file that does not exist; the
			// new owner derives the same path and libvirt makes the store from the firmware template when the
			// VM first starts. The cluster master keeps the earlier layout if a store it once recorded
			// disappears, so a lost store is never taken for one that was never created.
			if vmDirNVRAMFile(layout.NVRAM) {
				if _, err := os.Stat(layout.NVRAM); errors.Is(err, os.ErrNotExist) {
					layout.NVRAM = ""
				}
			}
		}
		if hasNICIdentity {
			if domain.UUID != vmID {
				return MigrationLayout{}, errors.New("VM native network placement has the wrong identity")
			}
			layout.NICPlacements, err = observeNICPlacements(layout.Spec, domain)
			if err != nil {
				return MigrationLayout{}, err
			}
		}
		if hasNICIdentity || observeTiming {
			state, err := managedVirsh(ctx, "domstate", vmID)
			if err != nil {
				return MigrationLayout{}, errors.New("VM native network state is unavailable")
			}
			switch strings.TrimSpace(string(state)) {
			case "shut off":
			case "running":
				live, err := dumpManagedDomain(ctx, vmID, true)
				if err != nil {
					return MigrationLayout{}, errors.New("cannot read the running VM's clock or network settings")
				}
				if observeTiming && !reflect.DeepEqual(guestTimingFromDomain(live), layout.GuestTiming) {
					return MigrationLayout{}, errors.New("the running VM's clock settings differ from its saved settings; stop the VM before moving it")
				}
				if hasNICIdentity {
					livePlacements, err := observeNICPlacements(layout.Spec, live)
					if err != nil || !reflect.DeepEqual(livePlacements, layout.NICPlacements) {
						return MigrationLayout{}, errors.New("the running VM's network adapters differ from its saved settings; wait for the adapter change to finish or stop the VM")
					}
				}
			default:
				return MigrationLayout{}, errors.New("the VM must be running or shut off to move it")
			}
		}
	}
	if err := layout.ValidateGuestTiming(); err != nil {
		return MigrationLayout{}, err
	}
	return layout, nil
}

// MigrationLayoutBlockedError tells inventory that the VM must not be moved from the layout its
// owner reports with it: the owner still holds resources that layout does not name.
type MigrationLayoutBlockedError struct {
	VMID     string
	Resource string
}

func (e *MigrationLayoutBlockedError) Error() string {
	return "VM " + e.VMID + " has retained original " + e.Resource + "; stop the VM and release its retained originals before retrying the move"
}

// Ordinary moves do not transfer retained originals. Keep their authoritative journals
// on the source until an explicit retained-resource release settles. carried are the retained files
// an import brought here with the VM, still in its folder.
func migrationRetainedResources(js []managedJournal, cur managedJournal) (carried []MigrationRetained, err error) {
	vmID := cur.Command.VM.ID
	released := releasedRetainedResources(js, vmID)
	chains, err := managedDiskChains(cur)
	if err != nil {
		return nil, err
	}
	current := func(path string) bool {
		return slices.ContainsFunc(chains, func(chain []string) bool { return slices.Contains(chain, path) })
	}
	for _, j := range js {
		if (j.Command.Kind != "vm-update" && (j.Command.Kind != "snapshot-revert" || !snapshotSettledCompleted(j))) ||
			j.Command.VM == nil || j.Command.VM.ID != vmID ||
			j.Result.Status != "succeeded" && j.Result.Status != "pending" && j.Result.Status != "needs_attention" {
			continue
		}
		unfinished := j.Result.Status != "succeeded"
		for _, path := range j.Retained {
			if unfinished || !released[managedRetainedReleaseResource{Producer: j.Command.OperationID, Path: path}] && !current(path) {
				err = &MigrationLayoutBlockedError{VMID: vmID, Resource: "disks"}
				if IsMigrationJournalID(j.Command.OperationID) && j.Command.VM.Folder == cur.Command.VM.Folder {
					carried = append(carried, MigrationRetained{Path: path, StorageID: j.RetainedStorage[path]})
				}
			}
		}
	}
	return carried, err
}

// CheckVMMigratePlacement is the placement check of a VM arriving with its disks already on
// cluster-shared storage: the same storage, network, media, capacity and conflict checks as a
// new placement, without reserving space for existing disks. Retained storage and actual
// ISO-backed artifacts remain requirements; historical attachment selections do not.
// An already-recorded arrival skips conflict/capacity checks, not backing-artifact checks.
func (e *ManagedEngine) CheckVMMigratePlacement(ctx context.Context, operationID string, spec protocol.VMCreateSpec, points []protocol.ClusterVMSnapshotDependencies, mediaArtifacts []string, timing ...*GuestTiming) ([]protocol.StorageRegistration, error) {
	if len(spec.Devices) != 0 || len(spec.USBDevices) != 0 {
		return nil, errors.New(protocol.VMHostBoundRefusal)
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock(lock)
	ctx, releasePrivateAuthority := beginPrivateNetworkAuthorityScope(ctx)
	defer releasePrivateAuthority()
	if err := e.checkMigrationTargetActive(MigrationJournalID(operationID)); err != nil {
		return nil, err
	}
	js, err := e.journals()
	if err != nil {
		return nil, err
	}
	if abandoned, err := e.clusterImportAbandoned(operationID); err != nil {
		return nil, err
	} else if abandoned {
		return nil, errors.New("VM move was abandoned on this host")
	}
	if managedDeletedVMs(js)[spec.ID] {
		return nil, errors.New("VM " + spec.ID + " was deleted on this host and cannot be defined here again")
	}
	storage, err := placementStorage(ctx, js, spec, nil)
	if err != nil {
		return nil, err
	}
	if len(points) != 0 && mediaArtifacts == nil {
		return nil, errors.New("the source host did not say which ISOs this VM's snapshots need")
	}
	for _, id := range mediaArtifacts {
		if id == "" {
			return nil, errors.New("snapshot backing media identity is empty")
		}
		artifact := protocol.VMCreateSpec{ClusterID: spec.ClusterID, HostID: spec.HostID, MediaID: id}
		if err = placementMedia(ctx, js, artifact, false); err != nil {
			return nil, fmt.Errorf("snapshot backing ISO %s: %w", id, err)
		}
	}
	if slices.ContainsFunc(js, func(j managedJournal) bool { return j.Command.OperationID == MigrationJournalID(operationID) }) {
		return storage, nil
	}
	if err = placementNetworks(ctx, js, spec); err != nil {
		return nil, err
	}
	if err = placementMedia(ctx, js, spec, false); err != nil {
		return nil, err
	}
	if err = placementSnapshotDependencies(ctx, js, spec, points); err != nil {
		return nil, err
	}
	if len(timing) == 0 {
		// Early generic placement has no owner layout yet; admission checks the actual profile.
		timing = []*GuestTiming{{}}
	}
	if err = e.managedCapacity(ctx, spec, js, timing...); err != nil {
		return nil, err
	}
	if err = vmConflict(js, spec); err != nil {
		return nil, err
	}
	if err = placementLibvirtConflict(ctx, spec); err != nil {
		return nil, err
	}
	return storage, nil
}

// AdmittedMigrationDomain reads immutable evidence for an exact arrival replay.
func (e *ManagedEngine) AdmittedMigrationDomain(ctx context.Context, operationID string, spec protocol.VMCreateSpec) ([]byte, string, error) {
	id := MigrationJournalID(operationID)
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return nil, "", err
	}
	defer unlock(lock)
	if err := e.checkMigrationTargetActive(id); err != nil {
		return nil, "", err
	}
	if abandoned, err := e.clusterImportAbandoned(operationID); err != nil {
		return nil, "", err
	} else if abandoned {
		return nil, "", errors.New("VM move was abandoned on this host")
	}
	js, err := e.journals()
	if err != nil {
		return nil, "", err
	}
	for _, j := range js {
		if j.Command.OperationID != id {
			continue
		}
		if j.Command.Kind != "vm-update" || j.Command.VM == nil || !reflect.DeepEqual(*j.Command.VM, spec) || len(j.Domain) == 0 ||
			(j.Stage != "migrating-in" && j.Stage != "defined") ||
			(j.Result.Status != "pending" && j.Result.Status != "needs_attention" && j.Result.Status != "succeeded") {
			return nil, "", errors.New("this host has no matching VM waiting for the move")
		}
		if _, err := MigrationDomainTiming(spec, j.Domain); err != nil {
			return nil, "", err
		}
		return j.Domain, j.TPMContainer, nil
	}
	return nil, "", errors.New("this host has no matching VM waiting for the move")
}

// MigrationDomainTiming observes timing from already bound migration XML, never defaults.
func MigrationDomainTiming(spec protocol.VMCreateSpec, raw []byte) (*GuestTiming, error) {
	var domain managedDomain
	if xml.Unmarshal(raw, &domain) != nil || domain.UUID != spec.ID {
		return nil, errors.New("migration domain timing has no matching VM identity")
	}
	timing := guestTimingFromDomain(domain)
	if err := timing.Valid(); err != nil {
		return nil, err
	}
	return timing, nil
}

type migrationDomain struct {
	domain             []byte
	mediaPath, drivers string
}

// MigrationDomainXML builds, without changing anything, the definition this host gives a VM
// arriving with layout: its own networks, media, leases and variable store for spec. The source
// is still running the VM with its volumes shared, so they are activated shared here too.
func (e *ManagedEngine) MigrationDomainXML(ctx context.Context, spec protocol.VMCreateSpec, layout MigrationLayout) ([]byte, error) {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock(lock)
	ctx, releasePrivateAuthority := beginPrivateNetworkAuthorityScope(ctx)
	defer releasePrivateAuthority()
	js, err := e.journals()
	if err != nil {
		return nil, err
	}
	d, err := e.migrationDomain(ctx, js, spec, layout, "sy")
	return d.domain, err
}

func (e *ManagedEngine) migrationDomain(ctx context.Context, js []managedJournal, spec protocol.VMCreateSpec, layout MigrationLayout, mode string) (migrationDomain, error) {
	if protocol.ValidateVMSpec(spec) != nil || layout.Spec.ID != spec.ID || len(layout.Disks) != len(spec.Disks) ||
		len(layout.Targets) != len(spec.Disks) || len(layout.DiskChains) != len(spec.Disks) || layout.MediaTarget == "" || layout.DriversTarget == "" {
		return migrationDomain{}, errors.New("VM " + spec.ID + " disk layout does not match its definition")
	}
	if err := layout.ValidateGuestTiming(); err != nil {
		return migrationDomain{}, err
	}
	if layout.GuestTiming != nil {
		if err := checkGuestTimingCapacity(ctx, spec, layout.GuestTiming); err != nil {
			return migrationDomain{}, err
		}
	}
	if err := ensureVMStorage(ctx, js, spec, mode); err != nil {
		return migrationDomain{}, err
	}
	var volumeAllowed func(string) error
	for i, head := range layout.Disks {
		diskCtx := ctx
		if strings.HasPrefix(head, "/dev/") {
			if volumeAllowed == nil {
				volumeAllowed = managedSharedLVMImagePathCheck(js, spec.ID)
			}
			diskCtx = withManagedDiskChainPaths(ctx, func(path string) error {
				if err := volumeAllowed(path); err != nil {
					return err
				}
				if !slices.Contains(layout.DiskChains[i], path) {
					return errors.New("VM backing image is outside its recorded migration chain")
				}
				return nil
			})
		}
		chain, err := observeManagedDiskChain(diskCtx, head)
		if err != nil || !slices.Equal(chain, layout.DiskChains[i]) {
			return migrationDomain{}, errors.New("disk " + spec.Disks[i].Name + " of VM " + spec.ID + " does not match the layout its owner recorded; inspect the disk before moving the VM")
		}
	}
	nets := make([]protocol.NetworkRegistration, len(spec.NICs))
	for i, nic := range spec.NICs {
		n, err := managedNetwork(js, nic.NetworkID)
		if err != nil {
			return migrationDomain{}, err
		}
		if err = verifyNetwork(ctx, n); err != nil {
			return migrationDomain{}, err
		}
		nets[i] = n
	}
	var out migrationDomain
	for _, resolve := range []struct {
		id   string
		into *string
	}{{spec.MediaID, &out.mediaPath}, {spec.DriversMediaID, &out.drivers}} {
		if resolve.id == "" {
			continue
		}
		_, path, _, err := resolveMediaPath(ctx, js, resolve.id)
		if err != nil {
			return migrationDomain{}, err
		}
		*resolve.into = path
	}
	leases, err := managedSanlockVMLeases(ctx, js, spec)
	if err != nil {
		return migrationDomain{}, err
	}
	if err = ensureManagedSanlockVMResources(ctx, leases); err != nil {
		return migrationDomain{}, err
	}
	// The store the owner's libvirt uses is the authority (a restore may have placed it apart
	// from where a new VM's goes); the journal's derivation is only for an owner never observed.
	nvram := layout.NVRAM
	if nvram == "" {
		nvram = managedNVRAMPath(spec, layout.Disks)
	}
	if !layout.LocalFirmware {
		if spec.Boot.Firmware == "uefi" && (nvram == "" || strings.HasPrefix(nvram, firmwareVariablesDir+string(filepath.Separator))) {
			return migrationDomain{}, errors.New("VM " + spec.ID + " keeps its UEFI variable store on its host, not beside a disk, so it cannot be moved")
		}
		if spec.Boot.TPMEnabled() && layout.TPM == "" {
			return migrationDomain{}, errors.New("VM " + spec.ID + " keeps its TPM state on its host, not beside a disk, so it cannot be moved")
		}
	}
	// A relocated VM takes over its TPM container: the exclusive activation above, or ext4's
	// multi-mount protection on NFS, proves its last host no longer writes it.
	if spec.Boot.TPMEnabled() && mode == "ey" {
		if layout.TPM != "" {
			if err = mountTPMContainer(ctx, layout.TPM, spec.ID); err != nil {
				return migrationDomain{}, err
			}
		}
		if err = verifyTPMState(spec.ID); err != nil {
			return migrationDomain{}, err
		}
	}
	out.domain, err = storageDomainXML(ctx, js, spec, nets, layout.Disks, layout.Targets, layout.MediaTarget, out.mediaPath, layout.DriversTarget, out.drivers, nvram, leases)
	if err == nil && layout.GuestTiming != nil {
		out.domain, err = applyGuestTiming(out.domain, layout.GuestTiming)
	}
	if err == nil && slices.ContainsFunc(spec.NICs, func(n protocol.VMNIC) bool { return n.ID != "" }) {
		out.domain, err = attachNICPlacements(out.domain, spec, layout.NICPlacements)
	}
	return out, err
}

// PrepareIncomingTPM gives a VM arriving by live migration a new TPM container of its own,
// mounted where libvirt keeps its TPM state, for QEMU's migration stream to fill. The source
// keeps writing its own container until the guest runs here. It returns the container's path,
// "" for a VM without a TPM. The container is made exclusively and its identity recorded for the
// operation (migrationTPMRecord); a retry reuses only that one.
func (e *ManagedEngine) PrepareIncomingTPM(ctx context.Context, operationID string, spec protocol.VMCreateSpec, layout MigrationLayout) (string, error) {
	if !spec.Boot.TPMEnabled() {
		return "", nil
	}
	if layout.TPM == "" {
		return "", errors.New("VM " + spec.ID + " keeps its TPM state on its host, not beside a disk, so it cannot be moved")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return "", err
	}
	defer unlock(lock)
	path := MigrationTPMContainer(layout.TPM, operationID)
	acquire, err := e.migrationTPMAcquisition(operationID)
	if err == nil {
		_, err = acquire.Take(ctx, path, func() error { return createTPMContainer(ctx, path, false) })
	}
	if err != nil {
		return "", err
	}
	return path, mountTPMContainer(ctx, path, spec.ID)
}

// migrationTPMRecord holds the identity of the TPM container a live move of operationID made here
// for its incoming guest, until adoption gives the container to the VM or the move's undo removes it.
func migrationTPMRecord(stateDir, operationID string) string {
	sum := sha256.Sum256([]byte(operationID))
	return filepath.Join(stateDir, "migrate-tpm-"+hex.EncodeToString(sum[:20]))
}

// migrationTPMAcquisition records what a live move of operationID makes in migrationTPMRecord.
func (e *ManagedEngine) migrationTPMAcquisition(operationID string) (Acquisition, error) {
	record := migrationTPMRecord(e.stateDir, operationID)
	var owned []OwnedArtifact
	if b, err := os.ReadFile(record); err == nil {
		if err = json.Unmarshal(b, &owned); err != nil {
			return Acquisition{}, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return Acquisition{}, err
	}
	return Acquisition{Owned: &owned, Save: func() error {
		b, err := json.Marshal(owned)
		if err == nil {
			err = atomicWrite(record, b)
		}
		return err
	}}, nil
}

// AdoptMigratedVM records spec, arriving with layout, as this host's current definition of the
// VM. With a nil domain it builds and defines the domain (a stopped VM relocated here); with a
// domain it records the definition libvirt already holds after a live migration. history, when
// the VM has snapshot points, is re-established from the items staged for operationID before
// the entry succeeds. Retrying the same operation finishes or confirms its own entry and never
// records a second one.
func (e *ManagedEngine) AdoptMigratedVM(ctx context.Context, operationID string, spec protocol.VMCreateSpec, layout MigrationLayout, domain []byte, history *protocol.ClusterVMSnapshotHistory) ([]byte, error) {
	id := MigrationJournalID(operationID)
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock(lock)
	ctx, releasePrivateAuthority := beginPrivateNetworkAuthorityScope(ctx)
	defer releasePrivateAuthority()
	if err := e.checkMigrationTargetActive(id); err != nil {
		return nil, err
	}
	if abandoned, err := e.clusterImportAbandoned(operationID); err != nil {
		return nil, err
	} else if abandoned {
		return nil, errors.New("VM move was abandoned on this host")
	}
	js, err := e.journals()
	if err != nil {
		return nil, err
	}
	define := domain == nil
	var j *managedJournal
	for i := range js {
		if js[i].Command.OperationID != id {
			continue
		}
		if js[i].Command.VM == nil || !reflect.DeepEqual(*js[i].Command.VM, spec) {
			return nil, errors.New("VM move operation already recorded a different definition on this host")
		}
		if js[i].Result.Status == "succeeded" {
			// A replay re-staged the history; nothing else removes it now.
			return js[i].Domain, e.removeArrivalStaging(operationID)
		}
		j = &js[i]
	}
	if j == nil {
		// Live adoption records an existing guest; readiness belongs to pre-cutover admission.
		if err := layout.ValidateGuestTiming(); err != nil {
			return nil, err
		}
		if !define && layout.GuestTiming != nil {
			var observed managedDomain
			if xml.Unmarshal(domain, &observed) != nil || observed.UUID != spec.ID || !reflect.DeepEqual(guestTimingFromDomain(observed), layout.GuestTiming) {
				return nil, errors.New("migrated domain does not preserve its observed guest timing profile")
			}
		}
		if managedDeletedVMs(js)[spec.ID] {
			return nil, errors.New("VM " + spec.ID + " was deleted on this host and cannot be defined here again")
		}
		if _, err := managedCurrent(js, spec.ID); err == nil {
			return nil, errors.New("VM " + spec.ID + " is already defined on this host")
		}
		d := migrationDomain{domain: domain}
		tpm := MigrationTPMContainer(layout.TPM, operationID)
		if define {
			domainCtx := ctx
			if clusterImportOperationMatches(operationID, spec.ID) {
				domainCtx = WithImportedVMSanlockResources(ctx)
				staged, err := stagedOrphanHistory(migrationHistoryDir(e.stateDir, operationID), spec.ID, history)
				if err == nil {
					err = relinkImportedLayers(ctx, js, spec, staged.journals, nil, layout.Retained, layout.DiskChains)
				}
				if err != nil {
					return nil, err
				}
			}
			if d, err = e.migrationDomain(domainCtx, js, spec, layout, "ey"); err != nil {
				return nil, err
			}
			tpm = layout.TPM
		}
		j = &managedJournal{
			Command: protocol.Command{OperationID: id, Kind: "vm-update", VM: &spec},
			Result:  protocol.Result{OperationID: id, Status: "pending", ObservedAt: time.Now().UTC()},
			Stage:   "migrating-in", Disks: append([]string(nil), layout.Disks...), DiskChains: layout.DiskChains,
			Targets: append([]string(nil), layout.Targets...), MediaTarget: layout.MediaTarget, DriversTarget: layout.DriversTarget,
			MediaPath: d.mediaPath, DriversPath: d.drivers, Domain: d.domain, TPMContainer: tpm,
		}
		if clusterImportOperationMatches(operationID, spec.ID) {
			j.ClusterImportOperationID = operationID
		}
		for _, r := range layout.Retained {
			if j.RetainedStorage == nil {
				j.RetainedStorage = map[string]string{}
			}
			j.Retained, j.RetainedStorage[r.Path] = append(j.Retained, r.Path), r.StorageID
		}
		if err = e.bumpDiskGeneration(spec.ID); err != nil {
			return nil, err
		}
		if err = e.save(*j); err != nil {
			return nil, err
		}
	}
	if define {
		path := filepath.Join(e.stateDir, id+".xml")
		if err = atomicWrite(path, j.Domain); err != nil {
			return nil, err
		}
		if _, err = managedVirsh(ctx, "define", path); err != nil {
			return nil, errors.New("Core cannot confirm the VM's settings were saved on this host; the move will retry")
		}
		// Libvirt's own autostart stays off for every managed VM; Core decides starts.
		if err = setAutostart(ctx, spec.ID); err != nil {
			return nil, err
		}
	}
	if history != nil {
		if err = e.adoptSnapshotHistory(ctx, operationID, j, *history); err != nil {
			return nil, err
		}
	}
	j.Stage = "defined"
	j.Result = protocol.Result{OperationID: id, Status: "succeeded", ObservedAt: time.Now().UTC()}
	if err = e.save(*j); err != nil {
		return nil, err
	}
	return j.Domain, e.removeArrivalStaging(operationID)
}

// removeArrivalStaging drops what an arrival keeps only until it is adopted: its staged snapshot
// history and the record of its incoming TPM container, which is now the VM's.
func (e *ManagedEngine) removeArrivalStaging(operationID string) error {
	return errors.Join(os.RemoveAll(migrationHistoryDir(e.stateDir, operationID)), e.removeMigrationTPMRecord(operationID))
}

// syncMigrationTPMRecords syncs the directory that holds the incoming TPM records; tests replace it.
var syncMigrationTPMRecords = syncManagedDir

// removeMigrationTPMRecord drops the incoming TPM record of operationID durably, so a power loss
// cannot bring back a record of a container that is gone or is now the VM's.
func (e *ManagedEngine) removeMigrationTPMRecord(operationID string) error {
	if err := os.RemoveAll(migrationTPMRecord(e.stateDir, operationID)); err != nil {
		return err
	}
	return syncMigrationTPMRecords(e.stateDir)
}

// MigrationDomainState observes vmID in this host's libvirt: running, paused, shut off, or
// absent when libvirt does not define it. Any other answer is an error, never an absence.
func MigrationDomainState(ctx context.Context, vmID string) (string, error) {
	if !uuidPattern.MatchString(vmID) {
		return "", errors.New("invalid VM identity")
	}
	listed := domains(ctx)
	if listed == nil {
		return "", errors.New("libvirt did not list its domains")
	}
	b, err := managedVirsh(ctx, "domstate", vmID)
	if err != nil {
		if !listed[vmID] && (strings.Contains(err.Error(), "failed to get domain") || strings.Contains(err.Error(), "Domain not found")) {
			return "absent", nil
		}
		return "", err
	}
	state := strings.TrimSpace(string(b))
	if state == domainAsleep {
		return "running", nil
	}
	return state, nil
}

var (
	domainJobTypeRe  = regexp.MustCompile(`(?m)^Job type:\s*(\S+)\s*$`)
	domainStatLineRe = regexp.MustCompile(`(?m)^(\w+):\s*(-?\d+)\s*$`)
)

// domainJobType and domainJobStats read virsh domjobinfo --rawstats: the job type, and each
// numeric statistic by its libvirt name.
func domainJobType(output string) (string, error) {
	match := domainJobTypeRe.FindStringSubmatch(output)
	if match == nil {
		return "", errors.New("unrecognized domjobinfo result")
	}
	switch strings.ToLower(match[1]) {
	case "0":
		return "none", nil
	case "1":
		return "bounded", nil
	case "2":
		return "unbounded", nil
	default:
		return strings.ToLower(match[1]), nil
	}
}

func domainJobStats(output string) map[string]int64 {
	out := map[string]int64{}
	for _, match := range domainStatLineRe.FindAllStringSubmatch(output, -1) {
		v, err := strconv.ParseInt(match[2], 10, 64)
		if err != nil {
			continue
		}
		out[match[1]] = v
	}
	return out
}

// MigrationJobIdle proves libvirt has no active domain job. An unreadable or unrecognized
// observation is not evidence that a peer-to-peer migration stopped after its caller exited.
func MigrationJobIdle(ctx context.Context, vmID string) error {
	if !uuidPattern.MatchString(vmID) {
		return errors.New("invalid VM identity")
	}
	info, err := managedVirsh(ctx, "domjobinfo", vmID)
	if err != nil {
		inactive := strings.HasSuffix(err.Error(), ": error: Requested operation is not valid: domain is not running")
		absent := strings.Contains(err.Error(), "failed to get domain") || strings.Contains(err.Error(), "Domain not found")
		if exitedWithError(err) && (inactive || absent) {
			// An incoming job's unsupported statistics are not proof of inactivity.
			// A domain appearing after an absent lookup must be observed again.
			state, stateErr := MigrationDomainState(ctx, vmID)
			if stateErr == nil && (state == "absent" || inactive && state == "shut off") {
				return nil
			}
			err = errors.Join(err, stateErr)
		}
		return errors.Join(errors.New("cannot tell whether the VM move has finished"), err)
	}
	found := false
	for _, line := range strings.Split(string(info), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		kind, err := domainJobType(line)
		if err != nil || found || kind != "none" {
			return errors.New("VM " + vmID + " has an active or unknown domain job")
		}
		found = true
	}
	if !found {
		return errors.New("VM " + vmID + " domain job state is unknown")
	}
	return nil
}

// MigrationJobProgress reads vmID's running migration job: the data libvirt has sent, still has
// to send, and expects to send in all. It is a query, so it does not wait for the job itself.
// A domain with no such job is an error.
func MigrationJobProgress(ctx context.Context, vmID string) (protocol.ClusterVMMigrationProgress, error) {
	if !uuidPattern.MatchString(vmID) {
		return protocol.ClusterVMMigrationProgress{}, errors.New("invalid VM identity")
	}
	raw, err := managedVirsh(ctx, "domjobinfo", vmID, "--rawstats")
	if err != nil {
		return protocol.ClusterVMMigrationProgress{}, err
	}
	kind, err := domainJobType(string(raw))
	stats := domainJobStats(string(raw))
	if err != nil || kind != "bounded" && kind != "unbounded" || stats["data_total"] <= 0 || stats["data_processed"] < 0 || stats["data_remaining"] < 0 {
		return protocol.ClusterVMMigrationProgress{}, errors.New("VM " + vmID + " has no migration job in progress")
	}
	// A storage copy reports its disk bytes apart from the memory's.
	return protocol.ClusterVMMigrationProgress{
		ProcessedBytes: uint64(stats["data_processed"] + max(stats["file_processed"], 0)),
		RemainingBytes: uint64(stats["data_remaining"] + max(stats["file_remaining"], 0)),
		TotalBytes:     uint64(stats["data_total"] + max(stats["file_total"], 0)),
	}, nil
}

// MigrateVMLive moves the running vmID to destination with libvirt's own peer-to-peer
// transport over TLS. The destination uses persistentXML for its live devices (without the
// console clipboard channel) and its complete persistent definition. This host undefines its
// own once the guest runs there. ctx alone bounds it: a large guest's transfer
// outlasts the cap on other native commands. libvirt refuses to migrate a domain with snapshot
// metadata, so the VM's points, which must be the ones historyNativeSHA256 binds ("" for none),
// are detached first, and the console clipboard channel, which QEMU cannot migrate, is
// unplugged. A failed attempt restores both here at once when the guest still runs here, and
// the move's activate step restores them on whichever host runs the guest. copyTargets are the
// disk targets (vda, ...) whose images libvirt copies into the images prepared on the destination
// (--copy-storage-inc); with none, every disk is shared and none is copied.
func (e *ManagedEngine) MigrateVMLive(ctx context.Context, vmID, destination, migrateURI string, persistentXML []byte, historyNativeSHA256 string, copyTargets []string) error {
	if !uuidPattern.MatchString(vmID) || len(persistentXML) == 0 {
		return errors.New("invalid live migration request")
	}
	liveXML, err := withoutConsoleChannel(persistentXML)
	if err != nil {
		return err
	}
	path := filepath.Join(e.stateDir, "migrate-"+vmID+".xml")
	if err := atomicWrite(path, persistentXML); err != nil {
		return err
	}
	defer os.Remove(path)
	livePath := filepath.Join(e.stateDir, "migrate-"+vmID+"-live.xml")
	if err := atomicWrite(livePath, liveXML); err != nil {
		return err
	}
	defer os.Remove(livePath)
	err = e.detachSnapshotMetadata(ctx, vmID, historyNativeSHA256)
	if err == nil {
		err = e.detachConsoleChannel(ctx, vmID)
	}
	if err == nil {
		args := []string{"--connect", "qemu:///system", "migrate", "--live", "--p2p", "--tls", "--persistent", "--undefinesource"}
		if len(copyTargets) > 0 {
			args = append(args, "--copy-storage-inc", "--migrate-disks", strings.Join(copyTargets, ","))
		}
		_, err = runUncapped(ctx, "virsh", append(args, "--xml", livePath, "--persistent-xml", path, vmID, destination, migrateURI)...)
	}
	if err != nil {
		// Even past ctx's deadline: the master's undo restores both again.
		undo := context.WithoutCancel(ctx)
		_ = e.RestoreConsoleChannel(undo, vmID)
		err = errors.Join(err, e.AttachSnapshotMetadata(undo, vmID))
	}
	return err
}

// ReleaseMigratedVM removes vmID from this host after the cluster master moved it elsewhere: the
// stopped definition is undefined (its shared variable store and TPM state kept, its snapshot
// metadata dropped: the points now live on the VM's new host). Definition journals are archived;
// terminal move receipts stay to fence old execution. A running guest is refused. After
// a live move the guest's TPM state lives in the container the target filled, so the container
// this host used is removed.
func (e *ManagedEngine) ReleaseMigratedVM(ctx context.Context, operationID, vmID string, live bool) error {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	return e.removeMigratedVM(ctx, operationID, vmID, true, func(js []managedJournal) string {
		if live {
			return vmTPMContainer(js, vmID)
		}
		return ""
	})
}

// AbortMigratedVM undoes an unfinished arrival of vmID: the stopped definition this host made
// for the move with any snapshot metadata it redefined, the move's own journal and its installed
// snapshot journals, and the incoming TPM container the move recorded making, while it is still the
// one made. Terminal move receipts stay fenced. The record is read, its
// container removed and the record dropped under the operations lock PrepareIncomingTPM holds.
func (e *ManagedEngine) AbortMigratedVM(ctx context.Context, operationID, vmID string) error {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	acquire, err := e.migrationTPMAcquisition(operationID)
	if err != nil {
		return err
	}
	incoming := ""
	for _, owned := range *acquire.Owned {
		if holds, err := owned.Holds(ctx); err != nil {
			return err
		} else if holds {
			incoming = owned.Path
		}
	}
	if err = e.removeMigratedVM(ctx, operationID, vmID, false, func([]managedJournal) string { return incoming }); err != nil {
		return err
	}
	return e.removeMigrationTPMRecord(operationID)
}

// removeMigratedVM undefines the stopped vmID, removes the TPM container tpm names, if any,
// what the move kept of the VM's snapshot metadata here, and archives its active journals while
// preserving terminal move fences. The caller holds the operations lock.
func (e *ManagedEngine) removeMigratedVM(ctx context.Context, operationID, vmID string, release bool, tpm func([]managedJournal) string) error {
	if !uuidPattern.MatchString(vmID) || operationID == "" {
		return errors.New("invalid VM move identity")
	}
	js, err := e.journals()
	if err != nil {
		return err
	}
	if release {
		if cur, err := managedCurrent(js, vmID); err == nil {
			if _, err := migrationRetainedResources(js, cur); err != nil {
				return err
			}
		}
	}
	state, err := MigrationDomainState(ctx, vmID)
	if err != nil {
		return err
	}
	if state != "absent" && slices.ContainsFunc(js, func(j managedJournal) bool {
		return j.Command.Kind == "vm-delete" && j.Command.Delete != nil && j.Command.Delete.VMID == vmID && j.Result.Status == "succeeded"
	}) {
		return errors.New("libvirt holds a different VM with this ID, so the move cleanup was refused")
	}
	if state != "absent" && state != "shut off" {
		return errors.New("VM " + vmID + " is " + state + " on this host, so its definition is kept")
	}
	if state == "shut off" {
		if err := e.retireCheckpointMetadata(ctx, vmID, nil); err != nil {
			return err
		}
		if _, err = managedVirsh(ctx, "undefine", vmID, "--keep-nvram", "--keep-tpm", "--snapshots-metadata"); err != nil {
			return errors.New("VM " + vmID + " definition could not be removed from this host; the move is retried from observation")
		}
	}
	if state, err = MigrationDomainState(ctx, vmID); err != nil || state != "absent" {
		return errors.New("Core cannot confirm the VM is gone from the source host after the move")
	}
	if err = errors.Join(e.removeCheckpointJournal(vmID), e.removeBackupIndexes(vmID)); err != nil {
		return err
	}
	if err = e.removeSnapshotMoveFiles(operationID, vmID); err != nil {
		return err
	}
	if container := tpm(js); container != "" {
		if err = unmountTPMContainer(ctx, vmID); err != nil {
			return err
		}
		if err = removeTPMContainer(ctx, container); err != nil {
			return err
		}
	}
	dir := migrationArchiveDir(e.stateDir, operationID)
	moved := false
	for _, j := range js {
		if migrationJournalVM(j.Command) != vmID {
			continue
		}
		if j.Command.Kind == "vm-delete" && j.Result.Status == "succeeded" {
			continue
		}
		if !moved {
			if err = os.MkdirAll(dir, 0700); err != nil {
				return err
			}
			moved = true
		}
		for _, name := range []string{j.Command.OperationID + ".json", j.Command.OperationID + ".xml"} {
			if err = os.Rename(filepath.Join(e.stateDir, name), filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	if !moved {
		return nil
	}
	if err = syncManagedDir(dir); err != nil {
		return err
	}
	return syncManagedDir(e.stateDir)
}

// SnapshotRedrive reports whether an unfinished snapshot journal can still change storage.
func (e *ManagedEngine) SnapshotRedrive(operationID string) (reservation *protocol.ClusterVMRecoveryReservation, unfinished bool) {
	if !protocol.ValidSnapshotOperationID(operationID) {
		return nil, false
	}
	j, err := e.readJournal(operationID + ".json")
	if err != nil || j.RecoveryStage == "" || j.RecoverySettled || j.RecoveryOutcome != "" {
		return nil, false
	}
	return j.RecoveryReservation, true
}

// ArchiveSnapshotSettledElsewhere sets aside the journal of a snapshot operation this host had
// reserved and the cluster master settled without it, as ReleaseMigratedVM archives a moved VM's,
// so nothing drives it again. It touches no storage, and only a journal that holds the master's
// reservation and has no outcome yet.
func (e *ManagedEngine) ArchiveSnapshotSettledElsewhere(ctx context.Context, operationID string) error {
	if !protocol.ValidSnapshotOperationID(operationID) {
		return errors.New("invalid snapshot operation identity")
	}
	// The journal is read again under the locks: a drive may have moved it on meanwhile.
	unfinished := func() (managedJournal, error) {
		j, err := e.readJournal(operationID + ".json")
		if err == nil && (j.RecoveryReservation == nil || j.RecoverySettled || j.RecoveryOutcome != "") {
			err = errors.New("snapshot operation " + operationID + " is no longer an unfinished reservation on this host")
		}
		return j, err
	}
	j, err := unfinished()
	if err != nil {
		return err
	}
	vmLock, err := managedSnapshotOperationLock(ctx, e.stateDir, j.RecoveryReservation.VMID)
	if err != nil {
		return err
	}
	defer managedSnapshotUnlock(vmLock)
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	if _, err = unfinished(); err != nil {
		return err
	}
	dir := migrationArchiveDir(e.stateDir, operationID)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	for _, name := range []string{operationID + ".json", operationID + ".xml"} {
		if err = os.Rename(filepath.Join(e.stateDir, name), filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err = syncManagedDir(dir); err != nil {
		return err
	}
	return syncManagedDir(e.stateDir)
}
