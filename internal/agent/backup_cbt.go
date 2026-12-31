// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// backupCBTScope names the repository, job and folder whose chain a VM's backup continues.
func backupCBTScope(run protocol.BackupRun) string {
	return run.RepositoryID + " " + run.PolicyID + " " + path.Dir(run.PointPath)
}

// Why a backup is a full rather than an increment, in the operator's words (BackupRun.FullReason).
const (
	backupFullFirst     = "No earlier backup from this host to build on."
	backupFullRestored  = "The VM was restored since its last backup."
	backupFullDisks     = "The VM's disks changed since its last backup."
	backupFullDamaged   = "An earlier backup is missing or damaged."
	backupFullUnread    = "Earlier backups could not be read."
	backupFullMonthly   = "Monthly full backup."
	backupFullUntracked = "No record of what changed since the last backup."
)

// latestCBTRun is the newest successful backup of vmID that this host captured for the run's job
// in the run's folder. Only the host that captured a point holds its index, so a VM that
// moved here starts a full. restored reports that the VM was restored since that backup, which
// then cannot be continued.
func latestCBTRun(s *Store, run protocol.BackupRun, vmID string) (latest protocol.BackupRun, restored bool, err error) {
	runs, err := listClusterBackupRuns(s)
	folder := path.Dir(run.PointPath)
	// A restored VM can have the same UUID, folder and disk generation as
	// the old guest. Its new disks cannot continue the old index.
	var restoredAt time.Time
	for _, published := range runs {
		if published.Status == "succeeded" && (published.Kind == protocol.BackupKindRestoreNew && published.NewVMID == vmID || published.Kind == protocol.BackupKindRestoreReplace && published.VMID == vmID) && published.CreatedAt.After(restoredAt) {
			restoredAt = published.CreatedAt
		}
		if published.Status == "succeeded" && !published.PointDeleted && published.ManifestSHA256 != "" && published.HostID == s.State.HostID &&
			published.RepositoryID == run.RepositoryID && published.VMID == vmID && published.PolicyID == run.PolicyID &&
			backupRunPublishes(published) && path.Dir(published.PointPath) == folder &&
			(published.CreatedAt.After(latest.CreatedAt) || published.CreatedAt.Equal(latest.CreatedAt) && published.RecoveryPointID > latest.RecoveryPointID) {
			latest = published
		}
	}
	return latest, latest.OperationID != "" && !latest.CreatedAt.After(restoredAt), err
}

// backupCBTParent requires a settled publication and a nonzero disk generation.
// It checks only manifests and artifact sizes in one session. If a full backup
// is needed, run.FullReason records why.
func backupCBTParent(ctx context.Context, s *Store, backend backupRepositoryStorage, run *protocol.BackupRun, vm protocol.VMCreateSpec, diskDigest string, generation uint64) (protocol.BackupManifest, string, error) {
	none := protocol.BackupManifest{}
	latest, restored, err := latestCBTRun(s, *run, vm.ID)
	switch {
	case err == nil && latest.OperationID == "":
		run.FullReason = backupFullFirst
		return none, "", nil
	case err != nil || generation == 0:
		run.FullReason = backupFullUntracked
		return none, "", nil
	case restored:
		run.FullReason = backupFullRestored
		return none, "", nil
	}
	if sessioner, ok := backend.(backupRepositorySessioner); ok {
		session, done, sessionErr := sessioner.session(ctx)
		if err = sessionErr; err == nil {
			defer done()
			backend = session
		}
	}
	var manifest protocol.BackupManifest
	var digest string
	var chain []backupChainPoint
	if err == nil {
		manifest, digest, err = statBackupRestoreManifest(ctx, backend, latest.PointPath)
	}
	if err == nil {
		if digest != latest.ManifestSHA256 {
			run.FullReason = backupFullDamaged
			return none, "", nil
		}
		if manifest.CBT == nil {
			run.FullReason = backupFullUntracked
			return none, "", nil
		}
		if spec, err := manifest.Spec(); err != nil || !slices.Equal(vm.Disks, spec.Disks) ||
			manifest.DiskIdentitySHA256 != diskDigest || manifest.CBT.DiskGeneration != generation {
			run.FullReason = backupFullDisks
			return none, "", nil
		}
		chain, err = resolveBackupCBT(ctx, backend, latest.PointPath, manifest)
	}
	damaged := errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrBackupConflict) || errors.Is(err, ErrBackupInvalid) || errors.Is(err, vmhost.ErrBackupManifestCorrupt)
	if damaged {
		// A share that went away during the walk also leaves its files missing.
		if verifyErr := verifyBackupReads(ctx, backend); verifyErr != nil {
			damaged, err = false, verifyErr
		}
	}
	_, drive := backend.(gdriveBackupStorage)
	switch {
	case err == nil && drive && driveFullDue(s, latest, chain[len(chain)-1].CapturedAt):
		run.FullReason = backupFullMonthly
		// Saved before the capture: driveFullDue reads it when this run fails, wherever that happens.
		return none, "", SettleClusterBackupRun(s, *run, nil)
	case err == nil:
		return manifest, digest, nil
	case damaged:
		run.FullReason = backupFullDamaged
		log.Printf("backup %s starts a full baseline: the chain of %s is missing or damaged: %v", run.OperationID, latest.RecoveryPointID, err)
	case backupParentUnreadRuns(s, latest) >= backupParentUnreadLimit:
		// Give transient read errors a chance to clear, but limit failed runs so backups
		// can resume. A hung repository stalls even a full backup.
		run.FullReason = backupFullUnread
		log.Printf("backup %s starts a full baseline: the chain of %s stayed unreadable for %d runs: %v", run.OperationID, latest.RecoveryPointID, backupParentUnreadLimit, err)
	default:
		return none, "", fmt.Errorf("%s: %w", backupParentUnread, err)
	}
	return none, "", nil
}

// backupParentUnread starts the error of a run that could not read the chain it continues.
const backupParentUnread = "The earlier backups this one builds on could not be read"

const backupParentUnreadLimit = 3

// backupParentUnreadRuns counts the runs since parent that failed because its chain was unreadable.
func backupParentUnreadRuns(s *Store, parent protocol.BackupRun) int {
	return failedRunsSince(s, parent, func(run protocol.BackupRun) bool { return strings.HasPrefix(run.Error, backupParentUnread) })
}

func failedRunsSince(s *Store, parent protocol.BackupRun, counts func(protocol.BackupRun) bool) int {
	runs, _ := listClusterBackupRuns(s)
	n := 0
	for _, run := range runs {
		if run.Status == "failed" && run.VMID == parent.VMID && backupCBTScope(run) == backupCBTScope(parent) &&
			run.CreatedAt.After(parent.CreatedAt) && counts(run) {
			n++
		}
	}
	return n
}

// driveFullDue reports that a VM's next backup to a Drive starts a new chain, because its chain began
// long enough ago. The other kinds merge old backups instead, which on Drive would download and upload
// the disks each time. After such a full failed, one incremental comes before it is tried again, so a VM
// too big for the line or for Google's daily limit still has its backups.
func driveFullDue(s *Store, latest protocol.BackupRun, began time.Time) bool {
	return driveEnv.now().Sub(began) > driveFullInterval(latest.VMID) &&
		failedRunsSince(s, latest, func(run protocol.BackupRun) bool { return run.FullReason == backupFullMonthly }) == 0
}

// driveFullInterval is 30 days less 0 to 9, fixed for each VM, so VMs first backed up on one night do not
// all send a full on one night.
func driveFullInterval(vmID string) time.Duration {
	sum := sha256.Sum256([]byte(vmID))
	return time.Duration(30-int(sum[0])%10) * 24 * time.Hour
}

// The logical disk identity stays constant when libvirt adds or merges layers.
func backupCBTDiskIdentity(vm protocol.VMCreateSpec, disks []vmhost.BackupDiskSource) string {
	if len(vm.Disks) != len(disks) || len(disks) == 0 {
		return ""
	}
	type diskIdentity struct {
		Target string
		Bytes  int64
		Spec   protocol.VMDisk
	}
	identities := make([]diskIdentity, len(disks))
	for i, disk := range disks {
		identities[i] = diskIdentity{disk.Target, disk.Bytes, vm.Disks[i]}
	}
	raw, _ := json.Marshal(identities)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Each writer reads the frozen chain under the same snapshot lock. A missing
// change list costs a local read. A missing index requires a full image.
func prepareSnapshotBackup(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, backend backupRepositoryStorage, run *protocol.BackupRun, snap vmhost.BackupSnapshot) (protocol.BackupManifest, []vmhost.BackupStream, error) {
	vm, disks := snap.VM, snap.Disks
	identity := backupCBTDiskIdentity(vm, disks)
	var empty protocol.BackupManifest
	generation, err := engine.BackupDiskGeneration(ctx, vm.ID)
	if err != nil {
		generation = 0
	} // An unreadable generation cannot continue an earlier point.
	if identity == "" {
		return empty, nil, errors.New("Core could not confirm which disks belong to this backup")
	}
	parent, digest, err := backupCBTParent(ctx, s, backend, run, vm, identity, generation)
	if err != nil {
		return empty, nil, err
	}
	scope, point := backupCBTScope(*run), run.RecoveryPointID
	cbt := &protocol.BackupCBT{Checkpoint: point, RootID: point, DiskGeneration: generation}
	if parent.CBT != nil {
		if engine.HasBackupIndex(vm.ID, scope, parent.RecoveryPointID, disks) {
			cbt.ParentID, cbt.ParentSHA256 = parent.RecoveryPointID, digest
			cbt.RootID, cbt.Depth = parent.CBT.RootID, parent.CBT.Depth+1
		} else {
			run.FullReason = backupFullUntracked
		}
	}
	changed := engine.AdvanceBackupChanges(ctx, snap, scope, cbt.ParentID, point)
	var streams []vmhost.BackupStream
	var artifacts []protocol.BackupDiskArtifact
	var total int64
	for i, disk := range disks {
		capture := vmhost.IndexedCapture{VMID: vm.ID, Scope: scope, Point: point, Disk: disk, Index: cbt.ParentID}
		if cbt.ParentID != "" {
			target := backupCBTDisk(parent, disk.Target)
			if target.Filename == "" {
				return empty, nil, ErrBackupInvalid
			}
			capture.Backing = "../" + cbt.ParentID + "/" + target.Filename
			capture.Changed = changed[i]
		}
		n, err := capture.CaptureBytes(ctx)
		if err != nil {
			return empty, nil, err
		}
		total += n
		maxBytes := vmhost.BackupCaptureMaxBytes(disk.Bytes, n, cbt.ParentID != "" && capture.Changed == nil)
		artifacts = append(artifacts, protocol.BackupDiskArtifact{Target: disk.Target, Filename: disk.Target + ".qcow2", Format: "qcow2"})
		streams = append(streams, vmhost.BackupStream{Target: disk.Target, MaxBytes: maxBytes, Capture: func(captureCtx context.Context, w io.WriterAt) error {
			capture.Dest = w
			return engine.CaptureIndexedDisk(captureCtx, capture)
		}})
	}
	work := 2 * total // capture and verification
	if _, drive := backend.(gdriveBackupStorage); drive {
		work += total // upload the verified local disk
	}
	vmhost.TransferProgressFrom(ctx).Step(0, 100, work)
	m, err := vmhost.BuildBackupManifest(point, run.RepositoryID, s.State.ClusterID, vm.ID, vm.Name, snap.Consistency, identity, vm, artifacts, snap.Firmware)
	if err != nil {
		return empty, nil, err
	}
	m.CapturedAt, m.PolicyID, m.CBT = snap.CreatedAt, run.PolicyID, cbt
	return m, streams, nil
}

func retireBackupIndexes(s *Store, run protocol.BackupRun, point protocol.BackupManifest) {
	if point.CBT == nil || run.HostID != s.State.HostID {
		return
	}
	// Unreadable jobs keep every other scope's index until a later settle.
	live, _ := backupCBTLiveScopes(s, run.VMID)
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if err := engine.RetireBackupIndexes(run.VMID, backupCBTScope(run), run.RecoveryPointID, live); err != nil {
		log.Printf("backup %s left earlier block indexes of VM %s: %v", run.OperationID, run.VMID, err)
	}
}

// removeFailedBackupIndexes deletes the block indexes that failed captures left:
// a failed run has no point, so nothing continues it. Those of any other run stay, one whose
// publication is uncertain included, since it may still settle as the next parent.
func removeFailedBackupIndexes(s *Store) {
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		log.Printf("block indexes of failed backups were not removed: %v", err)
		return
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	for _, run := range runs {
		// A failed restore names the point it read, which may be a parent.
		if run.Status != "failed" || !backupRunPublishes(run) || run.VMID == "" || run.RecoveryPointID == "" {
			continue
		}
		if err := engine.RemoveBackupIndex(run.VMID, backupCBTScope(run), run.RecoveryPointID); err != nil {
			log.Printf("backup %s left its block index: %v", run.OperationID, err)
		}
	}
}

// backupCBTLiveScopes are the scopes the VM's next backups continue: manual backups to each
// repository and each job that backs the VM up, in the VM's current folder.
func backupCBTLiveScopes(s *Store, vmID string) ([]string, error) {
	jobs, err := loadHostBackupJobs(s)
	if err != nil {
		return nil, err
	}
	vm, err := lookupClusterVMSpec(s, vmID)
	if err != nil {
		return nil, err
	}
	repos := jobs.repos
	if jobs.master {
		state, err := loadClusterBackupRepositories(s)
		if err != nil {
			return nil, err
		}
		repos = state.Repositories
	}
	scope := func(repo protocol.BackupRepository, policyID string) string {
		folder := protocol.BackupPointPath(repo.SiteName, ClusterName(s), s.State.ClusterID, protocol.BackupLayoutVMs, vm.Name, vm.ID, "")
		return backupCBTScope(protocol.BackupRun{RepositoryID: repo.ID, PolicyID: policyID, PointPath: folder})
	}
	live := []string{}
	for _, repo := range repos {
		live = append(live, scope(repo, ""))
	}
	for _, policy := range jobs.policies {
		if repo, ok := repos[policy.RepositoryID]; ok && slices.Contains(policy.VMIDs, vmID) {
			live = append(live, scope(repo, policy.ID))
		}
	}
	return live, nil
}

const backupFlattenInterval = 64
const backupMergeDir = ".backup-merge"

// CopyArtifacts writes complete files, so budget each artifact's logical size,
// including firmware and ancestors, rounded up to the filesystem block size.
func checkBackupCBTStagingSpace(root string, chain []backupChainPoint, captureBytes uint64) error {
	var space syscall.Statfs_t
	if err := syscall.Statfs(root, &space); err != nil {
		return err
	}
	blockSize := uint64(space.Frsize)
	if blockSize == 0 {
		blockSize = uint64(space.Bsize)
	}
	return requireBackupCBTStagingBlocks(space.Bavail, blockSize, chain, captureBytes)
}

func requireBackupCBTStagingBlocks(free, blockSize uint64, chain []backupChainPoint, captureBytes uint64) error {
	noSpace := errors.New("insufficient local scratch space to verify the CBT backup chain")
	if blockSize == 0 || uint64(len(chain))+1 > free {
		return noSpace
	}
	captureBlocks := captureBytes / blockSize
	if captureBytes%blockSize != 0 {
		captureBlocks++
	}
	free -= uint64(len(chain)) + 1 // One directory per point and one work root.
	if captureBlocks > free {
		return noSpace
	}
	free -= captureBlocks
	// Each intermediate full image replaces a delta in private staging.
	if len(chain) > backupFlattenInterval {
		spec, err := chain[0].Spec()
		if err != nil {
			return ErrBackupInvalid
		}
		for _, disk := range spec.Disks {
			if disk.SizeGiB <= 0 || disk.SizeGiB > 1<<30 {
				return ErrBackupInvalid
			}
			size := uint64(disk.SizeGiB) << 30
			blocks := (size + size/16 + blockSize - 1) / blockSize
			copies := uint64((len(chain) - 1) / backupFlattenInterval)
			if blocks > free/copies {
				return noSpace
			}
			free -= blocks * copies
		}
	}
	for _, point := range chain {
		for _, artifact := range vmhost.BackupArtifacts(point.BackupManifest) {
			if artifact.Size < 0 {
				return ErrBackupInvalid
			}
			size := uint64(artifact.Size)
			blocks := size / blockSize
			if size%blockSize != 0 {
				blocks++
			}
			if blocks > free {
				return noSpace
			}
			free -= blocks
		}
	}
	return nil
}
