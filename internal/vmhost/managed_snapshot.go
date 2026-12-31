// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const (
	maxManagedSnapshotFirmwareFiles = 256
	maxManagedSnapshotFirmwareBytes = 256 << 20
	managedSnapshotJournalLimit     = 1 << 20
)

type managedSnapshotRecord struct {
	GrowableVolumes     bool                                    `json:"growable_volumes,omitempty"`
	SnapshotID          string                                  `json:"snapshot_id"`
	Name                string                                  `json:"name"`
	Description         string                                  `json:"description,omitempty"`
	CreatedAt           time.Time                               `json:"created_at"`
	BeforeDomain        []byte                                  `json:"before_domain"`
	Before              managedSnapshotObservation              `json:"before"`
	ExpectedAfter       managedSnapshotObservation              `json:"expected_after"`
	ObservedAfter       *managedSnapshotObservation             `json:"observed_after,omitempty"`
	NativeXMLSHA256     string                                  `json:"native_xml_sha256,omitempty"`
	Firmware            []managedSnapshotFirmwareArtifact       `json:"firmware,omitempty"`
	StorageDependencies []managedSnapshotStorageDependency      `json:"storage_dependencies"`
	Dependencies        *protocol.ClusterVMSnapshotDependencies `json:"dependencies,omitempty"`
	// Capture is what was taken, recorded before the native call that takes it so a
	// restart cannot lose it; CaptureNote is the reason a quiesced capture fell back.
	Capture     string `json:"capture,omitempty"`
	CaptureNote string `json:"capture_note,omitempty"`
	// For a running backup with firmware, a lost reply before this proof fails the backup.
	BackupFirmwareVerified bool `json:"backup_firmware_verified,omitempty"`
	// Origin and OriginID are the schedule or backup run that took the point; empty for a manual one.
	Origin   string `json:"origin,omitempty"`
	OriginID string `json:"origin_id,omitempty"`
}

type managedSnapshotFirmwareSource struct {
	Kind     string                      `json:"kind"`
	Path     string                      `json:"path"`
	Manifest managedSnapshotFileManifest `json:"manifest"`
}

type managedSnapshotObservation struct {
	DomainState      string                           `json:"domain_state"`
	AutostartEnabled bool                             `json:"autostart_enabled"`
	DefinitionSHA256 string                           `json:"definition_sha256"`
	Disks            []managedSnapshotDiskObservation `json:"disks"`
}

type managedSnapshotDiskObservation struct {
	Target                string   `json:"target"`
	StorageID             string   `json:"storage_id"`
	StorageGeneration     uint64   `json:"storage_generation"`
	StorageIdentitySHA256 string   `json:"storage_identity_sha256"`
	Source                string   `json:"source"`
	Layers                []string `json:"layers"`
}

type managedSnapshotStorageDependency struct {
	StorageID            string `json:"storage_id"`
	Generation           uint64 `json:"generation"`
	IdentitySHA256       string `json:"identity_sha256"`
	SnapshotArtifactPath string `json:"snapshot_artifact_path"`
}

type managedSnapshotFirmwareArtifact struct {
	Kind             string                      `json:"kind"`
	SourcePath       string                      `json:"source_path"`
	SnapshotPath     string                      `json:"snapshot_path"`
	SourceManifest   managedSnapshotFileManifest `json:"source_manifest"`
	SnapshotManifest managedSnapshotFileManifest `json:"snapshot_manifest"`
}

type managedSnapshotFileManifest struct {
	Exists bool                          `json:"exists"`
	SHA256 string                        `json:"sha256,omitempty"`
	Files  []managedSnapshotFileMetadata `json:"files,omitempty"`
}

type managedSnapshotFileMetadata struct {
	RelativePath string `json:"relative_path"`
	SHA256       string `json:"sha256,omitempty"`
	Size         int64  `json:"size"`
	Mode         uint32 `json:"mode"`
	UID          uint32 `json:"uid"`
	GID          uint32 `json:"gid"`
	Directory    bool   `json:"directory,omitempty"`
}

// managedSnapshotIntentDigest hashes only immutable pre-reservation fields. ObservedAfter
// and SnapshotManifest are progress/effect evidence and must not change the digest on replay.
func managedSnapshotIntentDigest(command protocol.Command, record managedSnapshotRecord) (string, error) {
	if err := validateManagedSnapshotRequest(command); err != nil {
		return "", err
	}
	if record.Dependencies != nil {
		want, err := protocol.ClusterVMSnapshotDependenciesForSpec(*command.VM)
		if err != nil || !reflect.DeepEqual(*record.Dependencies, want) {
			return "", errors.New("snapshot resource dependencies differ from the captured VM definition")
		}
	}
	if record.CreatedAt.IsZero() || validateSnapshotBeforeDomain(record.BeforeDomain, record.Before) != nil ||
		validateManagedSnapshotObservation(record.Before) != nil ||
		validateManagedSnapshotObservation(record.ExpectedAfter) != nil || validateSnapshotIntentStorage(command, record) != nil {
		return "", errors.New("snapshot creation intent is incomplete")
	}
	firmwareSources := make([]managedSnapshotFirmwareSource, 0, len(record.Firmware))
	for _, firmware := range record.Firmware {
		if (firmware.Kind != "nvram" && firmware.Kind != "swtpm") || !filepath.IsAbs(firmware.SourcePath) ||
			filepath.Clean(firmware.SourcePath) != firmware.SourcePath || !filepath.IsAbs(firmware.SnapshotPath) ||
			filepath.Clean(firmware.SnapshotPath) != firmware.SnapshotPath || !validManagedSnapshotManifest(firmware.SourceManifest) {
			return "", errors.New("snapshot firmware source intent is invalid")
		}
		firmwareSources = append(firmwareSources, managedSnapshotFirmwareSource{Kind: firmware.Kind, Path: firmware.SourcePath, Manifest: firmware.SourceManifest})
	}
	sort.Slice(firmwareSources, func(i, j int) bool { return firmwareSources[i].Kind < firmwareSources[j].Kind })
	storageDependencies := append([]managedSnapshotStorageDependency(nil), record.StorageDependencies...)
	sort.Slice(storageDependencies, func(i, j int) bool { return storageDependencies[i].StorageID < storageDependencies[j].StorageID })
	intent := struct {
		GrowableVolumes     bool                                    `json:"growable_volumes,omitempty"`
		Command             protocol.Command                        `json:"command"`
		CreatedAt           time.Time                               `json:"created_at"`
		BeforeDomain        []byte                                  `json:"before_domain"`
		Before              managedSnapshotObservation              `json:"before"`
		ExpectedAfter       managedSnapshotObservation              `json:"expected_after"`
		FirmwareSources     []managedSnapshotFirmwareSource         `json:"firmware_sources,omitempty"`
		StorageDependencies []managedSnapshotStorageDependency      `json:"storage_dependencies"`
		Dependencies        *protocol.ClusterVMSnapshotDependencies `json:"dependencies,omitempty"`
	}{record.GrowableVolumes, command, record.CreatedAt, record.BeforeDomain, record.Before, record.ExpectedAfter, firmwareSources, storageDependencies, record.Dependencies}
	b, err := json.Marshal(intent)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:]), nil
}

func validateManagedSnapshotRequest(c protocol.Command) error {
	if c.Kind != "snapshot-create" || c.VM == nil || c.Snapshot == nil || !identifier.MatchString(c.OperationID) ||
		c.Snapshot.Valid() != nil || protocol.ValidateVMSpec(*c.VM) != nil ||
		c.Storage != nil || c.Network != nil || c.Media != nil || c.Power != nil || c.Delete != nil ||
		c.VMMedia != nil || c.DiskDetach != nil || c.DiskAttach != nil || c.StorageLifecycle != nil || c.ResourceLifecycle != nil || c.CredentialRetire != nil ||
		c.ZFSProvision != nil || c.ZFSReplace != nil || c.Cluster != nil || c.ManagementNetwork != nil ||
		c.Backup != nil || c.Restore != nil || c.BackupRepository != nil || c.SystemDiskReplace != nil {
		return errors.New("invalid snapshot creation request")
	}
	return nil
}

func validateSnapshotIntentStorage(command protocol.Command, record managedSnapshotRecord) error {
	if len(record.StorageDependencies) == 0 || len(record.Before.Disks) != len(record.ExpectedAfter.Disks) ||
		len(record.Before.Disks) == 0 || len(command.VM.Disks) != len(record.Before.Disks) {
		return errors.New("snapshot storage dependencies are incomplete")
	}
	dependencies := make(map[string]managedSnapshotStorageDependency, len(record.StorageDependencies))
	for _, dependency := range record.StorageDependencies {
		if dependency.StorageID == "" || dependency.Generation == 0 || !lowerSnapshotHash(dependency.IdentitySHA256) ||
			!filepath.IsAbs(dependency.SnapshotArtifactPath) || filepath.Clean(dependency.SnapshotArtifactPath) != dependency.SnapshotArtifactPath {
			return errors.New("snapshot storage dependency is invalid")
		}
		if _, exists := dependencies[dependency.StorageID]; exists {
			return errors.New("snapshot storage dependency is duplicated")
		}
		dependencies[dependency.StorageID] = dependency
	}
	usedDependencies := map[string]bool{}
	for i := range record.Before.Disks {
		before, after := record.Before.Disks[i], record.ExpectedAfter.Disks[i]
		if command.VM.Disks[i].StorageID != before.StorageID || before.Target != after.Target || before.StorageID != after.StorageID ||
			before.StorageGeneration != after.StorageGeneration || before.StorageIdentitySHA256 != after.StorageIdentitySHA256 ||
			before.Source != before.Layers[0] || after.Source != after.Layers[0] ||
			!sameSnapshotDiskSuffix(before.Layers, after.Layers) {
			return errors.New("snapshot expected disk projection does not preserve every prior layer")
		}
		dependency, exists := dependencies[before.StorageID]
		if !exists || dependency.Generation != before.StorageGeneration || dependency.IdentitySHA256 != before.StorageIdentitySHA256 {
			return errors.New("snapshot storage dependency is missing a writable disk repository")
		}
		usedDependencies[before.StorageID] = true
	}
	if len(usedDependencies) != len(dependencies) {
		return errors.New("snapshot storage dependency does not belong to a writable disk")
	}
	return nil
}

func sameSnapshotDiskSuffix(before, after []string) bool {
	if len(after) != len(before)+1 || after[1] != before[0] {
		return false
	}
	for i := range before {
		if after[i+1] != before[i] {
			return false
		}
	}
	return true
}

func lowerSnapshotHash(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validateManagedSnapshotRecord(operationID string, record managedSnapshotRecord) error {
	if operationID == "" || record.SnapshotID != operationID || record.Name == "" ||
		(protocol.VMSnapshotRequest{Name: record.Name, Description: record.Description}).Valid() != nil ||
		record.CreatedAt.IsZero() || !protocol.ValidSnapshotCapture(record.Capture, record.CaptureNote) || !protocol.ValidSnapshotOrigin(record.Origin, record.OriginID) ||
		validateSnapshotBeforeDomain(record.BeforeDomain, record.Before) != nil ||
		validateManagedSnapshotObservation(record.Before) != nil ||
		validateManagedSnapshotObservation(record.ExpectedAfter) != nil {
		return errors.New("managed snapshot journal record is invalid")
	}
	if record.ObservedAfter != nil && validateManagedSnapshotObservation(*record.ObservedAfter) != nil {
		return errors.New("managed snapshot observation is invalid")
	}
	if record.NativeXMLSHA256 != "" && !lowerSnapshotHash(record.NativeXMLSHA256) {
		return errors.New("managed snapshot native metadata digest is invalid")
	}
	if record.Dependencies != nil && record.Dependencies.Valid() != nil {
		return errors.New("managed snapshot resource dependencies are invalid")
	}
	if len(record.Firmware) > 2 {
		return errors.New("managed snapshot firmware capture is invalid")
	}
	seen := map[string]bool{}
	for _, artifact := range record.Firmware {
		if (artifact.Kind != "nvram" && artifact.Kind != "swtpm") || seen[artifact.Kind] ||
			!filepath.IsAbs(artifact.SourcePath) || filepath.Clean(artifact.SourcePath) != artifact.SourcePath ||
			!filepath.IsAbs(artifact.SnapshotPath) || filepath.Clean(artifact.SnapshotPath) != artifact.SnapshotPath ||
			!validManagedSnapshotManifest(artifact.SourceManifest) || !validManagedSnapshotManifest(artifact.SnapshotManifest) {
			return errors.New("managed snapshot firmware capture is invalid")
		}
		seen[artifact.Kind] = true
	}
	seenStorage := map[string]bool{}
	for _, storage := range record.StorageDependencies {
		if storage.StorageID == "" || storage.Generation == 0 || !lowerSnapshotHash(storage.IdentitySHA256) ||
			seenStorage[storage.StorageID] || !filepath.IsAbs(storage.SnapshotArtifactPath) ||
			filepath.Clean(storage.SnapshotArtifactPath) != storage.SnapshotArtifactPath {
			return errors.New("managed snapshot storage dependency is invalid")
		}
		seenStorage[storage.StorageID] = true
	}
	return nil
}

func validateSnapshotBeforeDomain(raw []byte, before managedSnapshotObservation) error {
	if len(raw) == 0 || len(raw) > 256<<10 {
		return errors.New("snapshot before-domain definition is missing or oversized")
	}
	var domain managedDomain
	if err := xml.Unmarshal(raw, &domain); err != nil || domain.UUID == "" {
		return errors.New("snapshot before-domain definition is invalid")
	}
	digest, err := snapshotDefinitionDigest(raw)
	if err != nil || digest != before.DefinitionSHA256 {
		return errors.New("snapshot before-domain definition differs from its observation")
	}
	targets, disks := make([]string, len(before.Disks)), make([]string, len(before.Disks))
	for i, disk := range before.Disks {
		targets[i], disks[i] = disk.Target, disk.Source
	}
	return verifyManagedDiskHeads(domain, targets, disks)
}

func validateManagedSnapshotObservation(observation managedSnapshotObservation) error {
	switch observation.DomainState {
	case "shut off", "running":
	default:
		return errors.New("managed snapshot requires a stopped or running VM with native autostart disabled")
	}
	if observation.AutostartEnabled || len(observation.DefinitionSHA256) != 64 || len(observation.Disks) == 0 {
		return errors.New("managed snapshot requires a stopped or running VM with native autostart disabled")
	}
	seenTargets, seenSources := map[string]bool{}, map[string]bool{}
	for _, disk := range observation.Disks {
		if disk.Target == "" || disk.StorageID == "" || disk.StorageGeneration == 0 || len(disk.StorageIdentitySHA256) != 64 ||
			!filepath.IsAbs(disk.Source) || filepath.Clean(disk.Source) != disk.Source ||
			len(disk.Layers) == 0 || len(disk.Layers) > maxManagedDiskChain ||
			seenTargets[disk.Target] || seenSources[disk.Source] || disk.Layers[0] != disk.Source {
			return errors.New("managed snapshot disk observation is incomplete or ambiguous")
		}
		seenTargets[disk.Target], seenSources[disk.Source] = true, true
		seenLayers := map[string]bool{}
		for _, layer := range disk.Layers {
			if !filepath.IsAbs(layer) || filepath.Clean(layer) != layer || seenLayers[layer] {
				return errors.New("managed snapshot disk chain is invalid")
			}
			seenLayers[layer] = true
		}
	}
	return nil
}

func (record managedSnapshotRecord) requireFirmwareSources() error {
	for _, artifact := range record.Firmware {
		if !artifact.SourceManifest.Exists {
			log.Printf("snapshot: %s state is missing at %s", artifact.Kind, artifact.SourcePath)
			if artifact.Kind == "nvram" {
				return errNoFirmwareVariables
			}
			return errors.New("the VM's TPM state is missing; check the VM's storage before taking a snapshot")
		}
	}
	return nil
}

func validManagedSnapshotManifest(manifest managedSnapshotFileManifest) bool {
	if !manifest.Exists {
		return manifest.SHA256 == "" && len(manifest.Files) == 0
	}
	if !lowerSnapshotHash(manifest.SHA256) || len(manifest.Files) == 0 {
		return false
	}
	if len(manifest.Files) > maxManagedSnapshotFirmwareFiles {
		return false
	}
	previous := ""
	totalBytes := int64(0)
	for _, file := range manifest.Files {
		if file.RelativePath == "" || filepath.IsAbs(file.RelativePath) || filepath.Clean(file.RelativePath) != file.RelativePath ||
			file.RelativePath == ".." || strings.HasPrefix(file.RelativePath, ".."+string(filepath.Separator)) ||
			len(file.RelativePath) > 256 || file.RelativePath <= previous || file.Size < 0 ||
			(file.Directory && file.Size != 0) || (!file.Directory && !lowerSnapshotHash(file.SHA256)) {
			return false
		}
		totalBytes += file.Size
		if totalBytes > maxManagedSnapshotFirmwareBytes {
			return false
		}
		previous = file.RelativePath
	}
	return true
}

// copyManagedSnapshotFirmware copies only regular files and directories. Libvirt-owned
// firmware state must not contain symlinks or special files; preserving ownership and
// mode is required for a later restore to the native NVRAM or swtpm location. An NVRAM
// volume is copied into a new volume, a TPM state tree into a new TPM container.
func copyManagedSnapshotFirmware(ctx context.Context, source, destination string) (managedSnapshotFileManifest, error) {
	if err := ctx.Err(); err != nil {
		return managedSnapshotFileManifest{}, err
	}
	if nvramVolume(destination) {
		return copyNVRAMVolume(ctx, source, destination, true)
	}
	if tpmContainer(destination) {
		return copyTPMContainer(ctx, source, destination)
	}
	if tpmContainer(source) {
		// A capture on NFS keeps the TPM state tree a container holds as a directory beside the
		// disk.
		var manifest managedSnapshotFileManifest
		err := withTPMTree(ctx, source, func(dir string) error {
			var err error
			manifest, err = copyManagedSnapshotFirmware(ctx, dir, destination)
			return err
		})
		return manifest, err
	}
	info, err := os.Lstat(source)
	if errors.Is(err, fs.ErrNotExist) {
		if _, destinationErr := os.Lstat(destination); !errors.Is(destinationErr, fs.ErrNotExist) {
			if destinationErr == nil {
				return managedSnapshotFileManifest{}, errors.New("snapshot firmware destination exists for missing source state")
			}
			return managedSnapshotFileManifest{}, destinationErr
		}
		return managedSnapshotFileManifest{}, nil
	}
	if err != nil {
		return managedSnapshotFileManifest{}, err
	}
	sourceManifest, err := managedSnapshotManifest(ctx, source)
	if err != nil {
		return managedSnapshotFileManifest{}, err
	}
	if !info.IsDir() && !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return managedSnapshotFileManifest{}, errors.New("VM firmware state contains an unsupported file type")
	}
	if _, err := os.Lstat(destination); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			return managedSnapshotFileManifest{}, errors.New("snapshot firmware destination already exists")
		}
		return managedSnapshotFileManifest{}, err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return managedSnapshotFileManifest{}, err
	}
	if err := copySnapshotNode(ctx, source, destination, info); err != nil {
		return managedSnapshotFileManifest{}, err
	}
	if err := syncManagedDir(filepath.Dir(destination)); err != nil {
		return managedSnapshotFileManifest{}, err
	}
	manifest, err := managedSnapshotManifest(ctx, destination)
	if err != nil {
		return managedSnapshotFileManifest{}, err
	}
	sourceAfter, err := managedSnapshotManifest(ctx, source)
	if err != nil {
		return managedSnapshotFileManifest{}, err
	}
	if !snapshotManifestsEqual(sourceManifest, sourceAfter) || !snapshotManifestsEqual(sourceAfter, manifest) {
		return managedSnapshotFileManifest{}, errors.New("VM firmware snapshot copy differs from its source")
	}
	return manifest, nil
}

func copySnapshotNode(ctx context.Context, source, destination string, info os.FileInfo) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if info.IsDir() {
		if err := os.Mkdir(destination, info.Mode().Perm()); err != nil {
			return err
		}
		entries, err := os.ReadDir(source)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			from, to := filepath.Join(source, entry.Name()), filepath.Join(destination, entry.Name())
			child, err := os.Lstat(from)
			if err != nil || child.Mode()&os.ModeSymlink != 0 || (!child.IsDir() && !child.Mode().IsRegular()) {
				return errors.New("VM firmware state contains an unsupported file type")
			}
			if err := copySnapshotNode(ctx, from, to, child); err != nil {
				return err
			}
		}
		if err := copySnapshotMetadata(destination, info); err != nil {
			return err
		}
		return syncManagedDir(destination)
	}
	return copySnapshotFile(source, destination, info)
}

func snapshotManifestsEqual(left, right managedSnapshotFileManifest) bool {
	if left.Exists != right.Exists || left.SHA256 != right.SHA256 || len(left.Files) != len(right.Files) {
		return false
	}
	for i := range left.Files {
		if left.Files[i] != right.Files[i] {
			return false
		}
	}
	return true
}

func copySnapshotFile(source, destination string, info os.FileInfo) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	syncErr := out.Sync()
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	return copySnapshotMetadata(destination, info)
}

func copySnapshotMetadata(path string, info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot preserve VM firmware ownership")
	}
	if err := os.Chown(path, int(stat.Uid), int(stat.Gid)); err != nil {
		return err
	}
	if err := os.Chmod(path, info.Mode().Perm()); err != nil {
		return err
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	err = f.Sync()
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func managedSnapshotManifest(ctx context.Context, root string) (managedSnapshotFileManifest, error) {
	if nvramVolume(root) {
		return nvramVolumeManifest(ctx, root)
	}
	if tpmContainer(root) {
		return tpmContainerManifest(ctx, root)
	}
	rootInfo, err := os.Lstat(root)
	if errors.Is(err, fs.ErrNotExist) {
		return managedSnapshotFileManifest{}, nil
	}
	if err != nil || rootInfo.Mode()&os.ModeSymlink != 0 || (!rootInfo.IsDir() && !rootInfo.Mode().IsRegular()) {
		return managedSnapshotFileManifest{}, errors.New("VM firmware state is not a regular file or directory")
	}
	files := []managedSnapshotFileMetadata{}
	var totalBytes int64
	add := func(path, relative string, info os.FileInfo) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) ||
			(!info.IsDir() && stat.Nlink != 1) {
			return errors.New("VM firmware state contains an unsupported file type")
		}
		size := info.Size()
		if info.IsDir() {
			size = 0
		}
		entry := managedSnapshotFileMetadata{RelativePath: relative, Size: size, Mode: uint32(info.Mode().Perm()), UID: stat.Uid, GID: stat.Gid, Directory: info.IsDir()}
		if !info.IsDir() {
			digest, err := snapshotFileDigest(path)
			if err != nil {
				return err
			}
			entry.SHA256 = digest
		}
		files = append(files, entry)
		if len(files) > maxManagedSnapshotFirmwareFiles {
			return errors.New("VM firmware state contains too many files")
		}
		totalBytes += entry.Size
		if totalBytes > maxManagedSnapshotFirmwareBytes {
			return errors.New("VM firmware state exceeds the snapshot capture limit")
		}
		return nil
	}
	if rootInfo.IsDir() {
		err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := os.Lstat(path)
			if err != nil {
				return err
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			if relative == "." {
				relative = "root"
			}
			return add(path, relative, info)
		})
	} else {
		err = add(root, "root", rootInfo)
	}
	if err != nil {
		return managedSnapshotFileManifest{}, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].RelativePath < files[j].RelativePath })
	encoded, err := json.Marshal(files)
	if err != nil {
		return managedSnapshotFileManifest{}, err
	}
	digest := sha256.Sum256(encoded)
	return managedSnapshotFileManifest{Exists: true, SHA256: hex.EncodeToString(digest[:]), Files: files}, nil
}

func snapshotFileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func snapshotObservationDigest(observation managedSnapshotObservation) (string, error) {
	if err := validateManagedSnapshotObservation(observation); err != nil {
		return "", err
	}
	b, err := json.Marshal(observation)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:]), nil
}

func managedSnapshotDescriptor(command protocol.Command, reservation protocol.ClusterVMRecoveryReservation, record managedSnapshotRecord) (protocol.ClusterVMSnapshot, error) {
	if reservation.Kind != "snapshot-create" || reservation.OperationID != record.SnapshotID ||
		validateManagedSnapshotReservation(command, record, reservation) != nil ||
		validateManagedSnapshotRecord(reservation.OperationID, record) != nil {
		return protocol.ClusterVMSnapshot{}, errors.New("snapshot catalog descriptor does not match its local journal")
	}
	descriptor := protocol.ClusterVMSnapshot{
		ID: reservation.OperationID, VMID: reservation.VMID, Name: record.Name, Description: record.Description,
		CreatedAt: record.CreatedAt, SpecRevision: reservation.SpecRevision, Capture: record.Capture, CaptureNote: record.CaptureNote, Origin: record.Origin, OriginID: record.OriginID,
		SpecSHA256: reservation.SpecSHA256, DiskIdentitySHA256: reservation.DiskIdentitySHA256, Dependencies: cloneSnapshotDependencies(record.Dependencies),
	}
	if err := descriptor.Valid(); err != nil {
		return protocol.ClusterVMSnapshot{}, err
	}
	return descriptor, nil
}

func validateManagedSnapshotReservation(command protocol.Command, record managedSnapshotRecord, reservation protocol.ClusterVMRecoveryReservation) error {
	if err := reservation.Valid(); err != nil {
		return err
	}
	intentSHA256, err := managedSnapshotIntentDigest(command, record)
	if err != nil {
		return err
	}
	specJSON, err := json.Marshal(command.VM)
	if err != nil {
		return err
	}
	disksJSON, err := json.Marshal(command.VM.Disks)
	if err != nil {
		return err
	}
	specDigest, diskDigest := sha256.Sum256(specJSON), sha256.Sum256(disksJSON)
	if reservation.Kind != "snapshot-create" || reservation.OperationID != command.OperationID ||
		reservation.ClusterID != command.VM.ClusterID || reservation.VMID != command.VM.ID ||
		reservation.OwnerHostID != command.VM.HostID || reservation.SpecRevision != command.VM.Revision ||
		reservation.SpecSHA256 != hex.EncodeToString(specDigest[:]) ||
		reservation.DiskIdentitySHA256 != hex.EncodeToString(diskDigest[:]) || reservation.IntentSHA256 != intentSHA256 {
		return errors.New("master snapshot reservation does not match the local snapshot intent")
	}
	return nil
}

func managedSnapshotAdmissionRefusal(reason string) error {
	switch reason {
	case "name-in-use":
		return errors.New("snapshot name is already in use on the cluster VM")
	case "catalog-full":
		return errors.New("cluster VM snapshot catalog is full")
	default:
		return errors.New("snapshot master returned an unsupported admission refusal")
	}
}

func managedSnapshotNativeName(operationID string) string {
	return "nex-" + operationID
}

func managedSnapshotExternalPath(directory, operationID, target string) (string, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || strings.ContainsRune(directory, ',') || !identifier.MatchString(operationID) || !managedSource.MatchString(target) {
		return "", errors.New("invalid managed snapshot disk destination")
	}
	return filepath.Join(directory, "snapshot-"+operationID+"-"+target+".qcow2"), nil
}

// snapshotOverlayPath names a capture's new writable layer: a file in the VM directory, or on
// shared LVM, where artifactPath is the volume group's device directory, a new volume named by
// the operation's tag so libvirt can open it.
func snapshotOverlayPath(artifactPath, vmID, operationID, target string) (string, error) {
	vg, found := strings.CutPrefix(artifactPath, "/dev/")
	if !found || !sharedVolumeGroupName.MatchString(vg) {
		return managedSnapshotExternalPath(artifactPath, operationID, target)
	}
	name := lvmVolumeName(vmID, "snap-"+lvmOperationTag(operationID)+"-"+target)
	path := lvmVolumePath(vg, name)
	if _, _, ok := lvmVolumeOf(path); !ok || !identifier.MatchString(operationID) || !managedSource.MatchString(target) || !lvmGuestVolumeNameFits(vg, name) {
		return "", errors.New("invalid managed snapshot disk destination")
	}
	return path, nil
}

func snapshotOverlayAbsent(ctx context.Context, path string) error {
	if _, _, ok := lvmVolumeOf(path); ok {
		exists, err := lvmVolumeExists(ctx, path)
		if err == nil && exists {
			err = errors.New("snapshot disk destination already exists")
		}
		return err
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			err = errors.New("snapshot disk destination already exists")
		}
		return err
	}
	return nil
}

// snapshotPrecreatesOverlays is true for a VM with a disk on shared LVM. libvirt cannot
// allocate a volume, so Core creates every new layer itself and libvirt reuses them; their
// presence is then no evidence that libvirt acted.
func snapshotPrecreatesOverlays(record managedSnapshotRecord) bool {
	for _, disk := range record.ExpectedAfter.Disks {
		if _, _, ok := lvmVolumeOf(disk.Source); ok {
			return true
		}
	}
	return false
}

// growableSnapshotDomain reports whether every disk of the domain can take a compact layer: an
// unleased, writable, unshared qcow2 block disk on shared LVM that stops the guest on a write error.
func growableSnapshotDomain(domain managedDomain) bool {
	if len(domain.Devices.Leases) != 0 {
		return false
	}
	found := false
	for _, disk := range domain.Devices.Disks {
		if disk.Device == "disk" {
			if disk.Type != "block" || disk.Source == nil || disk.Readonly != nil || disk.Shareable != nil || disk.Driver.Type != "qcow2" || disk.Driver.ErrorPolicy != "stop" {
				return false
			}
			if _, _, ok := lvmVolumeOf(disk.Source.Dev); !ok {
				return false
			}
			found = true
		}
	}
	return found
}

func snapshotLayerBytes(virtual, full uint64) uint64 {
	// Keep qcow2 metadata headroom even for large virtual disks.
	return full - virtual + min(virtual, uint64(2<<30))
}

// ensureSnapshotOverlays writes each new layer as an empty qcow2 over its current head. A
// layer left by an interrupted attempt is rewritten: the confirmed before-state proves no
// domain uses it. -u keeps qemu-img from opening a running guest's locked head.
func ensureSnapshotOverlays(ctx context.Context, j managedJournal) error {
	for i, disk := range j.Snapshot.ExpectedAfter.Disks {
		size := fmt.Sprintf("%dG", j.Command.VM.Disks[i].SizeGiB)
		if vg, name, ok := lvmVolumeOf(disk.Source); ok {
			exists, err := lvmVolumeExists(ctx, disk.Source)
			if err != nil {
				return err
			}
			if !exists {
				virtual := uint64(j.Command.VM.Disks[i].SizeGiB) << 30
				if j.Snapshot.GrowableVolumes && virtual > 2<<30 {
					full, measureErr := lvmImageBytes(ctx, virtual)
					if measureErr != nil {
						return measureErr
					}
					err = lvmCreateVolume(ctx, vg, name, snapshotLayerBytes(virtual, full), SnapshotGrowthVolumeTag)
				} else {
					err = lvmCreateImage(ctx, vg, name, virtual)
				}
				if err != nil {
					return err
				}
			} else if err = lvmActivateVM(ctx, vg, j.Command.VM.ID, "ey"); err != nil {
				return err
			}
		}
		if _, err := run(ctx, "qemu-img", "create", "-f", "qcow2", "-u", "-b", disk.Layers[1], "-F", "qcow2", disk.Source, size); err != nil {
			return errors.New("cannot create the snapshot's new disk layer")
		}
		if _, _, ok := lvmVolumeOf(disk.Source); !ok {
			if err := os.Chmod(disk.Source, 0600); err != nil {
				return err
			}
		}
	}
	return nil
}

// removeSnapshotPreparedOutputs removes what a capture prepared before libvirt ran: firmware
// copies and, when Core created them, the new layers no domain references.
func (e *ManagedEngine) removeSnapshotPreparedOutputs(ctx context.Context, record managedSnapshotRecord) error {
	if err := e.removeSnapshotFirmwareCopies(ctx, record); err != nil {
		return err
	}
	if !snapshotPrecreatesOverlays(record) {
		return nil
	}
	for _, disk := range record.ExpectedAfter.Disks {
		if _, _, ok := lvmVolumeOf(disk.Source); ok {
			if err := lvmRemoveVolume(ctx, disk.Source); err != nil {
				return err
			}
		} else if err := os.Remove(disk.Source); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

func snapshotDefinitionDigest(raw []byte) (string, error) {
	var domain managedDomain
	if err := xml.Unmarshal(raw, &domain); err != nil || domain.UUID == "" {
		return "", errors.New("cannot inspect VM definition for snapshot capture")
	}
	// Earlier Cores accepted clock timers but omitted them from this projection. Only
	// the new Windows enlightenment elements distinguish timer-aware captures from those old records.
	h := domain.Features.HyperV
	if domain.Clock != nil && (h == nil || h.VPIndex == nil && h.SynIC == nil && h.STimer == nil) {
		domain.Clock.Timers = nil
	}
	for i := range domain.Devices.Interfaces {
		nic := &domain.Devices.Interfaces[i]
		if nic.Alias == nil || !strings.HasPrefix(nic.Alias.Name, "ua-nex-nic-") {
			// Older captures omitted libvirt's automatic alias and NIC address.
			nic.Alias, nic.Address = nil, nil
			continue
		}
		if !uuidPattern.MatchString(strings.TrimPrefix(nic.Alias.Name, "ua-nex-nic-")) {
			return "", errors.New("snapshot network interface identity is invalid")
		}
	}
	for i := range domain.Devices.Disks {
		// Earlier captures omitted disk addresses.
		domain.Devices.Disks[i].Address = nil
		if domain.Devices.Disks[i].Readonly == nil && domain.Devices.Disks[i].Source != nil {
			domain.Devices.Disks[i].Source.File, domain.Devices.Disks[i].Source.Dev = "", ""
		}
	}
	// A block store holds its <source> on an indented line, and Path keeps that layout
	// whitespace. Snapshot metadata nests the saved domain two spaces deeper, so the same
	// definition read from there would hash differently. For a file store or a BIOS
	// VM the digest stays the one earlier Cores journaled, which never covered the loader or the
	// store's attributes.
	if domain.OS.NVRAM != nil && domain.OS.NVRAM.Type == "block" {
		domain.OS.NVRAM.Path = strings.TrimSpace(domain.OS.NVRAM.Path)
	} else {
		domain.OS.Loader = nil
		if domain.OS.NVRAM != nil {
			domain.OS.NVRAM = &nvramXML{Path: domain.OS.NVRAM.Path}
		}
	}
	b, err := xml.Marshal(domain)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:]), nil
}

func snapshotStorageIdentityDigest(storage protocol.StorageRegistration, access storageAccess) (string, error) {
	var identity any
	if storage.StorageKind() == protocol.StorageKindLocal {
		if !filepath.IsAbs(storage.Path) || filepath.Clean(storage.Path) != storage.Path || access.Path != storage.Path ||
			access.FilesystemID == "" || access.Identity != "local:"+storage.Path+":fsid="+access.FilesystemID ||
			!reflect.DeepEqual(access.Observed, protocol.StorageIdentity{}) {
			return "", errors.New("registered local VM storage identity is unavailable")
		}
		identityWithoutLocal := storage.Identity
		identityWithoutLocal.Local = nil
		if !reflect.DeepEqual(identityWithoutLocal, protocol.StorageIdentity{}) ||
			(storage.Identity.Local != nil && (storage.Identity.Local.FilesystemID == "" ||
				storage.Identity.Local.MountPoint == "" || storage.Identity.Local.MountRoot == "")) {
			return "", errors.New("registered local VM storage identity is unavailable")
		}
		identity = access.Identity
	} else {
		if !StorageIdentityMatchesExpected(storage.Identity, access.Observed) {
			return "", errors.New("registered VM storage identity changed")
		}
		observed := access.Observed
		if observed.SMB != nil && observed.SMB.MarkerID != "" {
			stable := *observed.SMB
			stable.FilesystemID = ""
			observed.SMB = &stable
		}
		identity = observed
	}
	b, err := json.Marshal(identity)
	if err != nil {
		return "", errors.New("registered VM storage identity is unavailable")
	}
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:]), nil
}

// errVMNotShutOff refuses a stopped snapshot step of a VM that is paused, crashed or running.
var errVMNotShutOff = errors.New("the VM must be shut off first")

// observeManagedSnapshot requires a running guest when running is set, a stopped one otherwise.
func (e *ManagedEngine) observeManagedSnapshot(ctx context.Context, js []managedJournal, current managedJournal, running bool) (managedSnapshotObservation, managedDomain, []byte, error) {
	vm := current.Command.VM
	if vm == nil || current.Result.Status != "succeeded" || len(current.Disks) != len(vm.Disks) || len(current.Targets) != len(current.Disks) {
		return managedSnapshotObservation{}, managedDomain{}, nil, errors.New("current managed VM disk evidence is incomplete")
	}
	if len(vm.Disks) == 0 {
		return managedSnapshotObservation{}, managedDomain{}, nil, errors.New("cannot take a snapshot of a VM with no disks")
	}
	stateOut, err := managedSnapshotProbe(ctx, "domstate", vm.ID)
	state := strings.TrimSpace(string(stateOut))
	switch {
	case err != nil:
		return managedSnapshotObservation{}, managedDomain{}, nil, err
	case running && state == "running":
	case !running && state == "shut off":
	default:
		if running {
			return managedSnapshotObservation{}, managedDomain{}, nil, errors.New("VM must be confirmed running before running snapshot creation")
		}
		return managedSnapshotObservation{}, managedDomain{}, nil, errVMNotShutOff
	}
	info, err := managedSnapshotProbe(ctx, "dominfo", vm.ID)
	if err != nil {
		return managedSnapshotObservation{}, managedDomain{}, nil, err
	}
	if !autostartDisabled(info) {
		return managedSnapshotObservation{}, managedDomain{}, nil, errors.New("VM native autostart must be confirmed disabled before snapshot creation")
	}
	// The persistent definition is the VM's definition of record: a later stopped snapshot,
	// revert or delete compares libvirt's persistent definition with it. A running guest's live
	// definition is not interchangeable with it (libvirt expands a host-model CPU there).
	raw, err := managedSnapshotProbe(ctx, "dumpxml", vm.ID, "--inactive")
	if err != nil {
		return managedSnapshotObservation{}, managedDomain{}, nil, err
	}
	if !running {
		if err = validateManagedDefinition(raw, current.Domain, current.Command.VM.USBDevices); err != nil {
			return managedSnapshotObservation{}, managedDomain{}, nil, err
		}
	}
	var domain managedDomain
	if err = xml.Unmarshal(raw, &domain); err != nil {
		return managedSnapshotObservation{}, managedDomain{}, nil, errors.New("persistent VM definition is invalid")
	}
	if running {
		// The guest writes through its live definition, so its disk heads must match too.
		liveRaw, err := managedSnapshotProbe(ctx, "dumpxml", vm.ID)
		if err != nil {
			return managedSnapshotObservation{}, managedDomain{}, nil, err
		}
		var live managedDomain
		if err = xml.Unmarshal(liveRaw, &live); err != nil {
			return managedSnapshotObservation{}, managedDomain{}, nil, errors.New("running VM definition is invalid")
		}
		if err = verifyManagedDiskHeads(live, current.Targets, current.Disks); err != nil {
			return managedSnapshotObservation{}, managedDomain{}, nil, err
		}
	}
	if err = verifyManagedDiskHeads(domain, current.Targets, current.Disks); err != nil {
		return managedSnapshotObservation{}, managedDomain{}, nil, err
	}
	chains, err := e.diskChains(ctx, js, current)
	if err != nil {
		return managedSnapshotObservation{}, managedDomain{}, nil, err
	}
	if len(chains) != len(current.Disks) {
		return managedSnapshotObservation{}, managedDomain{}, nil, errors.New("current VM backing-chain evidence is incomplete")
	}
	definitionDigest, err := snapshotDefinitionDigest(raw)
	if err != nil {
		return managedSnapshotObservation{}, managedDomain{}, nil, err
	}
	observation := managedSnapshotObservation{DomainState: state, DefinitionSHA256: definitionDigest}
	for i, disk := range current.Disks {
		storage, access, err := managedStorageByID(ctx, js, vm.Disks[i].StorageID, 0)
		if err != nil {
			return managedSnapshotObservation{}, managedDomain{}, nil, err
		}
		identityDigest, err := snapshotStorageIdentityDigest(storage, access)
		if err != nil {
			return managedSnapshotObservation{}, managedDomain{}, nil, err
		}
		observed, err := observeManagedDiskChain(ctx, disk)
		if err != nil || !slices.Equal(observed, chains[i]) {
			return managedSnapshotObservation{}, managedDomain{}, nil, errors.New("VM backing chain changed during snapshot preflight")
		}
		observation.Disks = append(observation.Disks, managedSnapshotDiskObservation{
			Target: current.Targets[i], StorageID: storage.ID, StorageGeneration: effectiveStorageGeneration(storage),
			StorageIdentitySHA256: identityDigest, Source: disk, Layers: observed,
		})
	}
	return observation, domain, raw, nil
}

func effectiveStorageGeneration(storage protocol.StorageRegistration) uint64 {
	if storage.Generation == 0 {
		return 1
	}
	return storage.Generation
}

// snapshotFirmwareSources names the firmware state a capture copies and where. A copy lives
// with the first disk: beside it in its VM directory, or on shared LVM (firstDiskRoot is then
// /dev/<vg>) in a new NVRAM volume or TPM container of the same volume group. A VM with a TPM
// container (container) has its TPM state copied from the container: a stopped VM's state
// directory is only the empty point it is mounted on.
func snapshotFirmwareSources(ctx context.Context, domain managedDomain, vmID, firstDiskRoot, operationID, container string) ([]managedSnapshotFirmwareArtifact, error) {
	artifacts := []managedSnapshotFirmwareArtifact{}
	if domain.OS.Firmware == "efi" {
		source := domain.OS.NVRAM.location()
		if source == "" {
			return nil, errors.New("UEFI VM has no inspectable NVRAM state")
		}
		if err := firmwareVariablesFile(source); err != nil {
			return nil, err
		}
		destination := filepath.Join(firstDiskRoot, "snapshot-"+operationID+"-nvram")
		if vg, _, ok := lvmVolumeOf(source); ok {
			destination = snapshotNVRAMVolume(vg, vmID, operationID, "")
		} else if firstDiskRoot == "" {
			return nil, errors.New("UEFI VM firmware state has no snapshot location beside its first disk")
		}
		manifest, err := managedSnapshotManifest(ctx, source)
		if err != nil {
			return nil, err
		}
		artifacts = append(artifacts, managedSnapshotFirmwareArtifact{Kind: "nvram", SourcePath: source, SnapshotPath: destination, SourceManifest: manifest})
	}
	if domain.Devices.TPM != nil && domain.Devices.TPM.Backend.Type == "emulator" {
		source, err := managedTPMStateSource(domain, vmID)
		if err != nil {
			return nil, err
		}
		if container != "" {
			source = container
		}
		manifest, err := managedSnapshotManifest(ctx, source)
		if err != nil {
			return nil, err
		}
		destination := filepath.Join(firstDiskRoot, "snapshot-"+operationID+"-swtpm")
		if vg, ok := strings.CutPrefix(firstDiskRoot, "/dev/"); ok {
			destination = snapshotTPMVolume(vg, vmID, operationID, "")
		}
		artifacts = append(artifacts, managedSnapshotFirmwareArtifact{Kind: "swtpm", SourcePath: source, SnapshotPath: destination, SourceManifest: manifest})
	}
	return artifacts, nil
}

type managedNativeSnapshotXML struct {
	Name         string `xml:"name"`
	Description  string `xml:"description"`
	State        string `xml:"state"`
	CreationTime string `xml:"creationTime"`
	Parent       struct {
		Name string `xml:"name"`
	} `xml:"parent"`
	Memory struct {
		Snapshot string `xml:"snapshot,attr"`
	} `xml:"memory"`
	Disks []struct {
		Name     string `xml:"name,attr"`
		Snapshot string `xml:"snapshot,attr"`
		Type     string `xml:"type,attr"`
		Driver   struct {
			Type string `xml:"type,attr"`
		} `xml:"driver"`
		Source struct {
			File string `xml:"file,attr"`
			Dev  string `xml:"dev,attr"`
		} `xml:"source"`
	} `xml:"disks>disk"`
	RevertDisks []struct {
		Name     string `xml:"name,attr"`
		Snapshot string `xml:"snapshot,attr"`
		Type     string `xml:"type,attr"`
		Driver   struct {
			Type string `xml:"type,attr"`
		} `xml:"driver"`
		Source struct {
			File string `xml:"file,attr"`
			Dev  string `xml:"dev,attr"`
		} `xml:"source"`
	} `xml:"revertDisks>disk"`
	Domain struct {
		Type  string `xml:"type,attr"`
		Inner string `xml:",innerxml"`
	} `xml:"domain"`
	// A running capture also saves the persistent definition here; domain is then the guest's
	// live definition, with its CPU expanded by libvirt.
	InactiveDomain struct {
		Type  string `xml:"type,attr"`
		Inner string `xml:",innerxml"`
	} `xml:"inactiveDomain"`
}

// savedDefinition is the definition a revert restores, as libvirt's own revert does: the saved
// persistent definition of a running capture, else the one domain saved. It is empty when the
// metadata saved none.
func (s managedNativeSnapshotXML) savedDefinition() string {
	saved := s.Domain
	if s.InactiveDomain.Type != "" {
		saved = s.InactiveDomain
	}
	if saved.Type == "" {
		return ""
	}
	return "<domain type=\"" + saved.Type + "\">" + saved.Inner + "</domain>"
}

func readManagedNativeSnapshotXML(ctx context.Context, vmID, name string) (managedNativeSnapshotXML, []byte, error) {
	b, err := managedSnapshotProbe(ctx, "snapshot-dumpxml", vmID, name)
	if err != nil {
		return managedNativeSnapshotXML{}, nil, err
	}
	var snapshot managedNativeSnapshotXML
	if err = xml.Unmarshal(b, &snapshot); err != nil || snapshot.Name != name || snapshot.Memory.Snapshot != "no" || len(snapshot.Disks) == 0 {
		return managedNativeSnapshotXML{}, nil, errors.New("native snapshot metadata does not match the stopped VM")
	}
	// shutoff is a stopped-domain capture; disk-snapshot is libvirt's running disk-only capture.
	switch snapshot.State {
	case "shutoff", "disk-snapshot":
	default:
		return managedNativeSnapshotXML{}, nil, errors.New("native snapshot metadata does not match the stopped VM")
	}
	// A volume's source is its device; File names every disk's image from here on.
	for i := range snapshot.Disks {
		if snapshot.Disks[i].Type == "block" {
			snapshot.Disks[i].Source.File = snapshot.Disks[i].Source.Dev
		}
	}
	for i := range snapshot.RevertDisks {
		if snapshot.RevertDisks[i].Type == "block" {
			snapshot.RevertDisks[i].Source.File = snapshot.RevertDisks[i].Source.Dev
		}
	}
	return snapshot, b, nil
}

func managedSnapshotXMLDigest(ctx context.Context, vmID, name string, record managedSnapshotRecord) (string, error) {
	snapshot, b, err := readManagedNativeSnapshotXML(ctx, vmID, name)
	if err != nil {
		return "", err
	}
	if len(snapshot.Disks) == 0 {
		return "", errors.New("native snapshot metadata does not match the stopped VM")
	}
	want := make(map[string]string, len(record.ExpectedAfter.Disks))
	for _, disk := range record.ExpectedAfter.Disks {
		want[disk.Target] = disk.Source
	}
	savedDomainXML := []byte("<domain type=\"" + snapshot.Domain.Type + "\">" + snapshot.Domain.Inner + "</domain>")
	var savedDomain managedDomain
	if snapshot.Domain.Type == "" || len(snapshot.Domain.Inner) == 0 || xml.Unmarshal(savedDomainXML, &savedDomain) != nil || savedDomain.UUID == "" {
		return "", errors.New("native snapshot metadata omits its saved VM definition")
	}
	savedDefinitionDigest, err := snapshotDefinitionDigest(savedDomainXML)
	if err != nil {
		return "", errors.New("native snapshot saved VM definition differs from the captured before-state")
	}
	if savedDefinitionDigest != record.Before.DefinitionSHA256 {
		// Running disk-only captures store a libvirt-normalized nested domain that can
		// differ from the live dumpxml hashed at intent time. Exact before disk heads
		// below remain the binding for those captures.
		if snapshot.State != "disk-snapshot" || record.Before.DomainState != "running" {
			return "", errors.New("native snapshot saved VM definition differs from the captured before-state")
		}
	}
	beforeTargets, beforeDisks := make([]string, len(record.Before.Disks)), make([]string, len(record.Before.Disks))
	for i, disk := range record.Before.Disks {
		beforeTargets[i], beforeDisks[i] = disk.Target, disk.Source
	}
	if err := verifyManagedDiskHeads(savedDomain, beforeTargets, beforeDisks); err != nil {
		return "", errors.New("native snapshot saved VM disks differ from the captured before-state")
	}
	readonlyTargets := map[string]bool{}
	for _, disk := range savedDomain.Devices.Disks {
		if disk.Readonly != nil || disk.Device == "cdrom" {
			readonlyTargets[disk.Target.Dev] = true
		}
	}
	seen := map[string]bool{}
	for _, disk := range snapshot.Disks {
		path, expectedDisk := want[disk.Name]
		if expectedDisk {
			if disk.Snapshot != "external" || disk.Source.File != path || seen[disk.Name] {
				return "", errors.New("native snapshot metadata has an unexpected writable disk projection")
			}
			seen[disk.Name] = true
		} else if !readonlyTargets[disk.Name] || disk.Snapshot != "no" {
			return "", errors.New("native snapshot metadata contains an unmanaged disk or snapshots read-only media")
		}
	}
	if len(seen) != len(want) {
		return "", errors.New("native snapshot metadata omits a writable disk")
	}
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:]), nil
}

func managedSnapshotAbsent(ctx context.Context, vmID, name string) (bool, error) {
	b, err := managedSnapshotProbe(ctx, "snapshot-list", vmID, "--name")
	if err != nil {
		return false, err
	}
	for _, existing := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(existing) == name {
			return false, nil
		}
	}
	return true, nil
}

func (e *ManagedEngine) snapshotIntent(ctx context.Context, command protocol.Command, js []managedJournal, current managedJournal, createdAt time.Time) (managedSnapshotRecord, string, []byte, error) {
	if command.VM == nil || len(command.VM.Disks) == 0 || len(current.Disks) == 0 {
		return managedSnapshotRecord{}, "", nil, errors.New("cannot take a snapshot of a VM with no disks")
	}
	state, err := managedSnapshotProbe(ctx, "domstate", command.VM.ID)
	if err != nil {
		return managedSnapshotRecord{}, "", nil, err
	}
	before, domain, raw, err := e.observeManagedSnapshot(ctx, js, current, strings.TrimSpace(string(state)) == "running")
	if err != nil {
		return managedSnapshotRecord{}, "", nil, err
	}
	if !reflect.DeepEqual(current.Command.VM, command.VM) {
		return managedSnapshotRecord{}, "", nil, errors.New("the VM changed since this snapshot was requested; refresh and try again")
	}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(*command.VM)
	if err != nil {
		return managedSnapshotRecord{}, "", nil, err
	}
	record := managedSnapshotRecord{SnapshotID: command.OperationID, Name: command.Snapshot.Name, Description: command.Snapshot.Description, CreatedAt: createdAt, BeforeDomain: append([]byte(nil), raw...), Before: before, Dependencies: &dependencies, Origin: command.Snapshot.Origin, OriginID: command.Snapshot.OriginID}
	var refusal string
	record.GrowableVolumes = growableSnapshotDomain(domain)
	if !record.GrowableVolumes {
		refusal = "domain requires unleased qcow2 block disks with error_policy=stop"
	}
	var sharedLVM bool
	if before.DomainState == "shut off" {
		record.Capture = protocol.SnapshotCaptureStopped
	}
	byStorage := map[string]managedSnapshotStorageDependency{}
	for i, disk := range command.VM.Disks {
		storage, access, err := managedStorageByID(ctx, js, disk.StorageID, 0)
		if err != nil {
			return managedSnapshotRecord{}, "", nil, err
		}
		vmDir := filepath.Join(access.Path, protocol.NexShareVMsDir, command.VM.Folder)
		if sharedLVMVolumeGroup(storage) != "" {
			vmDir = access.Path
			sharedLVM = true
			if record.GrowableVolumes {
				iscsi := storage.Identity.ISCSI
				refusal = "missing shared-LVM repository identity"
				if iscsi != nil {
					refusal = SharedLVMCompactionRefusal(RequireSharedLVMCompactionReady(ctx, SharedLVMManifestRepository{
						ID: storage.ID, Name: storage.Name, Generation: storage.Generation,
						VolumeGroup: sharedLVMVolumeGroup(storage), VolumeGroupUUID: iscsi.VolumeGroupUUID,
					}))
				}
				record.GrowableVolumes = refusal == ""
			}
		} else if err := managedRepositorySubdir(ctx, js, storage.ID, vmDir); err != nil {
			return managedSnapshotRecord{}, "", nil, err
		}
		if !managedVMOwns(storage, access.Path, command.VM.ID, current.Disks[i]) {
			return managedSnapshotRecord{}, "", nil, errors.New("managed disk is outside its registered VM storage directory")
		}
		identity, err := snapshotStorageIdentityDigest(storage, access)
		if err != nil || identity != before.Disks[i].StorageIdentitySHA256 || effectiveStorageGeneration(storage) != before.Disks[i].StorageGeneration {
			return managedSnapshotRecord{}, "", nil, errors.New("VM storage registration changed during snapshot preflight")
		}
		dep, ok := byStorage[storage.ID]
		if ok && (dep.IdentitySHA256 != identity || dep.Generation != effectiveStorageGeneration(storage) || dep.SnapshotArtifactPath != vmDir) {
			return managedSnapshotRecord{}, "", nil, errors.New("VM storage registration resolves to inconsistent paths")
		}
		byStorage[storage.ID] = managedSnapshotStorageDependency{StorageID: storage.ID, Generation: effectiveStorageGeneration(storage), IdentitySHA256: identity, SnapshotArtifactPath: vmDir}
		newHead, err := snapshotOverlayPath(vmDir, command.VM.ID, command.OperationID, current.Targets[i])
		if err != nil {
			return managedSnapshotRecord{}, "", nil, err
		}
		if err := snapshotOverlayAbsent(ctx, newHead); err != nil {
			return managedSnapshotRecord{}, "", nil, err
		}
	}
	if !sharedLVM || record.GrowableVolumes {
		refusal = ""
	}

	for _, dependency := range byStorage {
		record.StorageDependencies = append(record.StorageDependencies, dependency)
	}
	sort.Slice(record.StorageDependencies, func(i, j int) bool {
		return record.StorageDependencies[i].StorageID < record.StorageDependencies[j].StorageID
	})
	_, firstAccess, err := managedStorageByID(ctx, js, command.VM.Disks[0].StorageID, 0)
	if err != nil {
		return managedSnapshotRecord{}, "", nil, err
	}
	firstRoot := filepath.Join(firstAccess.Path, protocol.NexShareVMsDir, command.VM.Folder)
	if vg, _, ok := lvmVolumeOf(current.Disks[0]); ok {
		firstRoot = "/dev/" + vg
	}
	record.Firmware, err = snapshotFirmwareSources(ctx, domain, command.VM.ID, firstRoot, command.OperationID, vmTPMContainer(js, command.VM.ID))
	if err != nil {
		return managedSnapshotRecord{}, "", nil, err
	}
	if err := record.requireFirmwareSources(); err != nil {
		return managedSnapshotRecord{}, "", nil, err
	}
	record.ExpectedAfter = managedSnapshotObservation{DomainState: before.DomainState, AutostartEnabled: before.AutostartEnabled, DefinitionSHA256: before.DefinitionSHA256}
	for _, disk := range before.Disks {
		vmDir := byStorage[disk.StorageID].SnapshotArtifactPath
		head, err := snapshotOverlayPath(vmDir, command.VM.ID, command.OperationID, disk.Target)
		if err != nil {
			return managedSnapshotRecord{}, "", nil, err
		}
		record.ExpectedAfter.Disks = append(record.ExpectedAfter.Disks, managedSnapshotDiskObservation{
			Target: disk.Target, StorageID: disk.StorageID, StorageGeneration: disk.StorageGeneration,
			StorageIdentitySHA256: disk.StorageIdentitySHA256, Source: head,
			Layers: append([]string{head}, disk.Layers...),
		})
	}
	if err := validateManagedSnapshotRecord(command.OperationID, record); err != nil {
		return managedSnapshotRecord{}, "", nil, err
	}
	if _, err := managedSnapshotIntentDigest(command, record); err != nil {
		return managedSnapshotRecord{}, "", nil, err
	}
	return record, refusal, raw, nil
}

func managedSnapshotOperationLock(ctx context.Context, stateDir, vmID string) (*os.File, error) {
	return managedSnapshotLock(ctx, stateDir, vmID, syscall.LOCK_EX)
}

// Only the frozen backup reader and growth of the writable head can share
// a fixed chain. Anything that can move a layer or release a volume is exclusive.
func managedSnapshotLock(ctx context.Context, stateDir, vmID string, mode int) (*os.File, error) {
	if !identifier.MatchString(vmID) {
		return nil, errors.New("invalid VM identity for snapshot lock")
	}
	digest := sha256.Sum256([]byte(vmID))
	path := filepath.Join(stateDir, "snapshot-"+hex.EncodeToString(digest[:12])+".lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, errors.Join(ErrOwnershipUnconfirmed, err)
	}
	for {
		err = syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			_ = f.Close()
			return nil, errors.Join(ErrOwnershipUnconfirmed, err)
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// tryManagedSnapshotOperationLock takes vmID's snapshot lock only if no snapshot operation of
// the VM holds it now.
func tryManagedSnapshotOperationLock(ctx context.Context, stateDir, vmID string) (*os.File, error) {
	once, cancel := context.WithCancel(ctx)
	cancel() // a done context makes the lock a single attempt
	f, err := managedSnapshotOperationLock(once, stateDir, vmID)
	if errors.Is(err, context.Canceled) {
		return nil, errors.New("a snapshot operation of the VM is in progress")
	}
	return f, err
}

func managedSnapshotUnlock(f *os.File) {
	if f != nil {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
}

func (e *ManagedEngine) saveSnapshotJournal(j managedJournal) error {
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	if len(b) > managedSnapshotJournalLimit {
		return errors.New("this VM has too many snapshot records to save")
	}
	return atomicWrite(filepath.Join(e.stateDir, j.Command.OperationID+".json"), b)
}

func managedSnapshotPoints(js []managedJournal, operationID string) (managedJournal, bool) {
	for _, j := range js {
		if j.Command.OperationID == operationID {
			return j, true
		}
	}
	return managedJournal{}, false
}

func (e *ManagedEngine) updateSnapshotCurrentProjection(ctx context.Context, j managedJournal, raw []byte) error {
	if j.Command.VM == nil || j.Snapshot == nil || j.Snapshot.ObservedAfter == nil {
		return errors.New("completed snapshot has no current disk projection")
	}
	js, err := e.journals()
	if err != nil {
		return err
	}
	cur, err := managedCurrent(js, j.Command.VM.ID)
	if err != nil || !reflect.DeepEqual(cur.Command.VM, j.Command.VM) {
		return errors.New("managed VM current definition changed during snapshot creation")
	}
	cur.Disks = make([]string, len(j.Snapshot.ObservedAfter.Disks))
	cur.DiskChains = make([][]string, len(cur.Disks))
	for i, disk := range j.Snapshot.ObservedAfter.Disks {
		cur.Disks[i] = disk.Source
		cur.DiskChains[i] = append([]string(nil), disk.Layers...)
	}
	cur.Domain = append([]byte(nil), raw...)
	return e.save(cur)
}

type snapshotCreatedAtKey struct{}

// WithSnapshotCreatedAt makes a snapshot create that has no journal yet record at as its created
// time, so a name derived from an instant and the catalog's created time agree. A create that is
// already journaled keeps the time it recorded.
func WithSnapshotCreatedAt(ctx context.Context, at time.Time) context.Context {
	return context.WithValue(ctx, snapshotCreatedAtKey{}, at)
}

func (e *ManagedEngine) CreateStoppedSnapshot(
	ctx context.Context,
	command protocol.Command,
	reserve func(context.Context, protocol.Command, string, time.Time) (protocol.ClusterVMRecoveryReservation, error),
	settle func(context.Context, protocol.ClusterVMRecoveryEvidence) error,
) (protocol.Result, error) {
	result := protocol.Result{OperationID: command.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if err := validateManagedSnapshotRequest(command); err != nil || reserve == nil || settle == nil || e == nil || e.stateDir == "" {
		return result, errors.New("invalid stopped snapshot operation")
	}
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		return result, err
	}
	real, err := filepath.EvalSymlinks(e.stateDir)
	if err != nil || real != e.stateDir {
		return result, errors.New("managed state must not use symlinks")
	}
	vmID := command.VM.ID
	vmLock, err := managedSnapshotOperationLock(ctx, e.stateDir, vmID)
	if err != nil {
		return result, err
	}
	defer managedSnapshotUnlock(vmLock)
	defer e.releaseVMVolumes(ctx, vmID)
	inFlight.Lock()
	if inFlight.ids[command.OperationID] {
		inFlight.Unlock()
		return result, errors.New("snapshot operation is already running")
	}
	inFlight.ids[command.OperationID] = true
	inFlight.Unlock()
	defer func() {
		inFlight.Lock()
		delete(inFlight.ids, command.OperationID)
		inFlight.Unlock()
	}()

	commandJSON, _ := json.Marshal(command)
	global, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return result, err
	}
	js, err := e.journals()
	if err != nil {
		unlock(global)
		return result, err
	}
	j, exists := managedSnapshotPoints(js, command.OperationID)
	if exists {
		oldJSON, _ := json.Marshal(j.Command)
		if !reflect.DeepEqual(commandJSON, oldJSON) {
			unlock(global)
			result.Error = "operation ID already belongs to different input"
			return result, nil
		}
		if j.RecoverySettled {
			unlock(global)
			return j.Result, nil
		}
	} else {
		if err = recoveryReservationRefusal(js, command); err != nil {
			unlock(global)
			result.Error = err.Error()
			return result, nil
		}
		current, currentErr := managedCurrent(js, vmID)
		if currentErr != nil || !reflect.DeepEqual(current.Command.VM, command.VM) {
			unlock(global)
			result.Error = "the VM changed since this snapshot was requested; refresh and try again"
			return result, nil
		}
		if len(command.VM.Disks) == 0 {
			unlock(global)
			result.Error = "cannot take a snapshot of a VM with no disks"
			return result, nil
		}
		createdAt := time.Now().UTC()
		if at, ok := ctx.Value(snapshotCreatedAtKey{}).(time.Time); ok {
			createdAt = at.UTC()
		}
		record := managedSnapshotRecord{SnapshotID: command.OperationID, Name: command.Snapshot.Name, Description: command.Snapshot.Description, CreatedAt: createdAt, Origin: command.Snapshot.Origin, OriginID: command.Snapshot.OriginID}
		j = managedJournal{Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "pending", ObservedAt: createdAt}, Stage: "snapshot-preflight", RecoveryStage: "preflight", Snapshot: &record}
		if err = e.countDiskChange(ctx, js, command); err != nil {
			unlock(global)
			return result, err
		}
		if err = e.saveSnapshotJournal(j); err != nil {
			unlock(global)
			if removeErr := e.removePreflightSnapshot(ctx, command.OperationID); removeErr != nil {
				result.Status, result.Error = "needs_attention", errors.Join(err, removeErr).Error()
				return result, nil
			}
			return result, err
		}
	}
	unlock(global)

	if j.RecoveryStage == "preflight" {
		var fullReason string
		js, err = e.journals()
		if err == nil {
			current, currentErr := managedCurrent(js, vmID)
			if currentErr != nil || !reflect.DeepEqual(current.Command.VM, command.VM) {
				err = errors.New("snapshot request no longer matches the current managed VM definition")
			} else {
				record, reason, currentXML, intentErr := e.snapshotIntent(ctx, command, js, current, j.Snapshot.CreatedAt)
				j.Snapshot = &record
				err = intentErr
				if err == nil {
					j.Domain = currentXML
					fullReason = reason
				}
			}
		}
		if err != nil {
			return e.failSnapshotPreflight(ctx, result, command.OperationID, err)
		}
		j.RecoveryStage, j.Stage = "local-intent", "snapshot-local-intent"
		j.RecoveryOutcome = ""
		j.Disks, j.DiskChains = snapshotProjection(*j.Snapshot, false)
		// Size the complete post-effect record before any master or native effect. The
		// source/copy manifests are required to match, and the XML digest is fixed-width.
		sized := j
		sized.Snapshot = cloneManagedSnapshotRecord(j.Snapshot)
		for i := range sized.Snapshot.Firmware {
			sized.Snapshot.Firmware[i].SnapshotManifest = sized.Snapshot.Firmware[i].SourceManifest
		}
		sized.Snapshot.ObservedAfter = cloneSnapshotObservation(&sized.Snapshot.ExpectedAfter)
		sized.Snapshot.NativeXMLSHA256 = strings.Repeat("0", 64)
		sized.RecoveryReservation = &protocol.ClusterVMRecoveryReservation{
			OperationID: command.OperationID, Kind: "snapshot-create", ClusterID: command.VM.ClusterID,
			VMID: command.VM.ID, OwnerHostID: command.VM.HostID, Epoch: ^uint64(0),
			SpecRevision: command.VM.Revision, SpecSHA256: strings.Repeat("0", 64),
			DiskIdentitySHA256: strings.Repeat("0", 64), IntentSHA256: strings.Repeat("0", 64),
			OwnerOperationOrder: ^uint64(0),
		}
		sized.RecoveryStage, sized.RecoveryOutcome = "completed", "completed"
		sized.Disks, sized.DiskChains = snapshotProjection(*sized.Snapshot, true)
		// libvirt may expand device addresses and emit backingStore XML; reserve a
		// conservative 64 KiB above the observed definition before any side effects.
		sized.Domain = make([]byte, len(j.Domain)+(64<<10))
		if b, marshalErr := json.Marshal(sized); marshalErr != nil || len(b) > managedSnapshotJournalLimit {
			if marshalErr != nil {
				err = marshalErr
			} else {
				err = errors.New("this VM has too many snapshot records to save")
			}
			return e.failSnapshotPreflight(ctx, result, command.OperationID, err)
		}
		if err = e.saveSnapshotUnderLock(ctx, j, false); err != nil {
			return e.failSnapshotPreflight(ctx, result, command.OperationID, err)
		}
		if fullReason != "" {
			log.Printf("shared-LVM snapshot allocation=full planned=true operation=%s origin=%q reason=%q", command.OperationID, command.Snapshot.Origin, fullReason)
		}
	} else if j.Snapshot == nil || validateManagedSnapshotRecord(command.OperationID, *j.Snapshot) != nil {
		return result, errors.New("snapshot journal intent is invalid")
	}
	if j.RecoveryStage == "completed" || j.RecoveryStage == "failed-before-effects" {
		if j.RecoveryStage == "completed" && j.RecoveryReservation != nil {
			// The evidence re-proves the completed point in whatever state the guest is now:
			// its native metadata, the persistent definition and the disk chains.
			evidence, err := e.ClusterVMRecoveryEvidence(ctx, *j.RecoveryReservation)
			if err != nil {
				return e.snapshotAttention(ctx, j, err)
			}
			if err = e.publishSnapshotCurrent(ctx, j, j.Domain); err != nil {
				return e.snapshotAttention(ctx, j, err)
			}
			return e.settleSnapshotEvidence(ctx, j, evidence, settle)
		}
		return e.settleSnapshot(ctx, j, settle)
	}

	intentDigest, err := managedSnapshotIntentDigest(command, *j.Snapshot)
	if err != nil {
		return result, err
	}
	if j.RecoveryReservation == nil {
		reservation, reserveErr := reserve(ctx, command, intentDigest, j.Snapshot.CreatedAt)
		if reserveErr != nil {
			return e.abortSnapshotLocalIntent(ctx, j, reserveErr)
		}
		// Master reservation succeeded: never abort/delete the journal. A mismatched
		// reservation cannot be bound (readJournal would reject it); keep local-intent
		// and raise needs_attention so the operator reconciles the master hold.
		if err := validateManagedSnapshotReservation(command, *j.Snapshot, reservation); err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
		j.RecoveryReservation, j.RecoveryStage, j.Stage = &reservation, "reserved", "snapshot-reserved"
		j.Result.Status, j.Result.Error = "pending", ""
		if err := e.saveSnapshotUnderLock(ctx, j, true); err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
	} else if err := validateManagedSnapshotReservation(command, *j.Snapshot, *j.RecoveryReservation); err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	if j.RecoveryReservation.AdmissionRefusal != "" {
		if j.RecoveryStage != "reserved" {
			return e.snapshotAttention(ctx, j, errors.New("master admission refusal conflicts with the saved native snapshot stage"))
		}
		return e.failSnapshotBeforeEffects(ctx, j, settle, managedSnapshotAdmissionRefusal(j.RecoveryReservation.AdmissionRefusal))
	}

	_, currentRaw, _, observed, err := e.reconcileSnapshotHeads(ctx, j)
	if err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	beforeHash, beforeErr := snapshotObservationDigest(j.Snapshot.Before)
	afterHash, afterErr := snapshotObservationDigest(j.Snapshot.ExpectedAfter)
	// A host restart can leave a running capture's guest shut off; compare it as planned.
	planned := withPlannedDomainState(j.Snapshot.Before, observed)
	stopped := planned.DomainState != observed.DomainState
	observed = planned
	// Libvirt normally thaws the guest. An interrupted native call may have
	// pivoted the disks before thawing, so check either outcome on recovery.
	if j.RecoveryStage == "native" && !stopped && j.Snapshot.Capture == protocol.SnapshotCaptureQuiesced && checkGuestThawed(ctx, vmID) != nil {
		if err := confirmGuestThawed(context.WithoutCancel(ctx), vmID); err != nil {
			return e.snapshotAttention(ctx, j, fmt.Errorf("the interrupted snapshot may have left the VM's filesystems frozen: %w", err))
		}
	}
	observedHash, observedErr := snapshotObservationDigest(observed)
	if beforeErr != nil || afterErr != nil || observedErr != nil {
		return e.snapshotAttention(ctx, j, errors.Join(beforeErr, afterErr, observedErr))
	}
	present, presenceErr := managedSnapshotXMLDigest(ctx, vmID, managedSnapshotNativeName(command.OperationID), *j.Snapshot)
	absent, absenceErr := managedSnapshotAbsent(ctx, vmID, managedSnapshotNativeName(command.OperationID))
	outputErr := snapshotOutputHeadsAbsent(*j.Snapshot)
	metadataAbsent := absenceErr == nil && absent
	metadataPresent := presenceErr == nil
	action := managedSnapshotResumeAction(j.RecoveryStage, beforeHash == observedHash, afterHash == observedHash, metadataPresent, metadataAbsent, outputErr == nil)
	if stopped && action == "create" {
		action = "failed-before-effects"
	}
	if action == "complete" {
		j.Snapshot.ObservedAfter = cloneSnapshotObservation(&observed)
		j.Snapshot.NativeXMLSHA256 = present
		j.Disks, j.DiskChains = snapshotProjection(*j.Snapshot, true)
		j.Domain = append([]byte(nil), currentRaw...)
		j.RecoveryStage, j.RecoveryOutcome, j.Stage = "completed", "completed", "snapshot-completed"
		j.Result.Status, j.Result.Error = "pending", ""
		if err = e.saveSnapshotUnderLock(ctx, j, true); err != nil {
			return result, err
		}
		if err = e.publishSnapshotCurrent(ctx, j, currentRaw); err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
		return e.settleSnapshot(ctx, j, settle)
	}
	if action == "needs-attention" {
		if outputErr != nil {
			return e.snapshotAttention(ctx, j, outputErr)
		}
		if presenceErr != nil && absenceErr != nil {
			return e.snapshotAttention(ctx, j, errors.New("native snapshot metadata state cannot be established"))
		}
		if presenceErr == nil || !metadataAbsent {
			return e.snapshotAttention(ctx, j, errors.New("native snapshot metadata exists but disk state does not match its reserved result"))
		}
		return e.snapshotAttention(ctx, j, errors.New("VM disk state differs from both the before and expected snapshot projections"))
	}
	if action == "failed-before-effects" {
		if err = e.removeSnapshotPreparedOutputs(ctx, *j.Snapshot); err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
		return e.failSnapshotBeforeEffects(ctx, j, settle, errors.New("interrupted native snapshot has no observable effects and was not replayed"))
	}
	if action != "create" {
		return e.snapshotAttention(ctx, j, errors.New("snapshot resume decision is not safe"))
	}
	if err := j.Snapshot.requireFirmwareSources(); err != nil {
		return e.failSnapshotBeforeEffects(ctx, j, settle, err)
	}
	mode, _ := ctx.Value(backupCaptureKey{}).(string)
	if j.Snapshot.Before.DomainState == "shut off" && j.Snapshot.Origin != protocol.SnapshotOriginBackup {
		// libvirt refuses offline snapshots with checkpoints. A backup already retired its own.
		if err = e.RetireBackupCheckpoints(ctx, vmID); err != nil {
			return e.failSnapshotBeforeEffects(ctx, j, settle, err)
		}
	}
	if j.Snapshot.Before.DomainState == "running" && mode == protocol.BackupCaptureStopped {
		return e.failSnapshotBeforeEffects(ctx, j, settle, errors.New("shut down the VM to take a stopped backup"))
	}
	if j.RecoveryStage != "native" {
		j.RecoveryStage, j.Stage = "native", "snapshot-native"
		j.Result.Status, j.Result.Error = "pending", ""
		if err = e.saveSnapshotUnderLock(ctx, j, true); err != nil {
			return result, err
		}
	}
	if err = e.ensureSnapshotFirmwareCopies(ctx, &j); err != nil {
		cause := errors.New("VM firmware snapshot capture failed")
		if errors.Is(snapshotFirmwareUnchanged(ctx, *j.Snapshot), errSnapshotFirmwareChanged) {
			cause = errSnapshotFirmwareChanged
		}
		if cleanupErr := e.removeSnapshotPreparedOutputs(ctx, *j.Snapshot); cleanupErr != nil {
			return e.snapshotAttention(ctx, j, errors.Join(err, cleanupErr))
		}
		return e.failSnapshotBeforeEffects(ctx, j, settle, cause)
	}
	if len(j.Snapshot.Firmware) > 0 {
		if err = e.saveSnapshotUnderLock(ctx, j, true); err != nil {
			return result, err
		}
	}
	if err = e.confirmSnapshotSources(ctx, j); err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	if snapshotPrecreatesOverlays(*j.Snapshot) {
		if err = ensureSnapshotOverlays(ctx, j); err != nil {
			if cleanupErr := e.removeSnapshotPreparedOutputs(ctx, *j.Snapshot); cleanupErr != nil {
				return e.snapshotAttention(ctx, j, errors.Join(err, cleanupErr))
			}
			return e.failSnapshotBeforeEffects(ctx, j, settle, err)
		}
	}
	if j.Snapshot.Before.DomainState == "running" && j.Snapshot.Capture == "" {
		// The agent is pinged just before the freeze, not read from the cached inventory probe.
		// The decision is journaled before the native call so a restart cannot lose it.
		j.Snapshot.Capture = protocol.SnapshotCaptureCrash
		if mode != protocol.BackupCaptureOnline && guestAgentAnswers(ctx, vmID) {
			j.Snapshot.Capture = protocol.SnapshotCaptureQuiesced
		} else if mode == protocol.BackupCaptureQuiesced {
			if cleanupErr := e.removeSnapshotPreparedOutputs(ctx, *j.Snapshot); cleanupErr != nil {
				return e.snapshotAttention(ctx, j, cleanupErr)
			}
			return e.failSnapshotBeforeEffects(ctx, j, settle, errors.New("a quiesced backup needs a responding guest agent in the VM"))
		}
		if err = e.saveSnapshotUnderLock(ctx, j, true); err != nil {
			return result, err
		}
	}
	// Recheck the copies after the agent ping, before any native effect.
	if err = snapshotFirmwareUnchanged(ctx, *j.Snapshot); err != nil {
		if cleanupErr := e.removeSnapshotPreparedOutputs(ctx, *j.Snapshot); cleanupErr != nil {
			return e.snapshotAttention(ctx, j, errors.Join(err, cleanupErr))
		}
		return e.failSnapshotBeforeEffects(ctx, j, settle, err)
	}
	for {
		if err = e.runNativeSnapshot(ctx, j); err == nil {
			// A firmware change during the freeze invalidates the backup. The native
			// snapshot still exists and must settle, even on a failed verification.
			if j.Snapshot.Origin == protocol.SnapshotOriginBackup && j.Snapshot.Before.DomainState == "running" && len(j.Snapshot.Firmware) != 0 {
				j.Snapshot.BackupFirmwareVerified = snapshotFirmwareUnchanged(ctx, *j.Snapshot) == nil
			}
			break
		}
		// The command crossed libvirt's boundary. Only an exact unchanged before-state
		// and absent native metadata prove that no snapshot effect occurred.
		_, _, _, latestObservation, observeErr := e.reconcileSnapshotHeads(ctx, j)
		stillAbsent, absentErr := managedSnapshotAbsent(ctx, vmID, managedSnapshotNativeName(command.OperationID))
		if observeErr == nil && absentErr == nil && stillAbsent {
			got, digestErr := snapshotObservationDigest(latestObservation)
			if digestErr == nil && got == beforeHash {
				if j.Snapshot.Capture == protocol.SnapshotCaptureQuiesced && quiesceFailure(err) {
					// The freeze failed. Core captures over the guest only once its thaw is
					// confirmed, and then takes a crash capture in this same operation.
					if thawErr := confirmGuestThawed(context.WithoutCancel(ctx), vmID); thawErr != nil {
						return e.snapshotAttention(ctx, j, fmt.Errorf("the guest's filesystem freeze failed and the guest may still be frozen: %w", thawErr))
					}
					if mode == protocol.BackupCaptureQuiesced {
						err = errors.New("the guest agent could not freeze the VM's filesystems for a quiesced backup")
					} else {
						// The thaw wait is a window like the one before the first call: the guest
						// kept running, so its firmware copies must still match.
						if firmwareErr := snapshotFirmwareUnchanged(ctx, *j.Snapshot); firmwareErr != nil {
							if cleanupErr := e.removeSnapshotPreparedOutputs(ctx, *j.Snapshot); cleanupErr != nil {
								return e.snapshotAttention(ctx, j, errors.Join(firmwareErr, cleanupErr))
							}
							return e.failSnapshotBeforeEffects(ctx, j, settle, firmwareErr)
						}
						j.Snapshot.Capture, j.Snapshot.CaptureNote = protocol.SnapshotCaptureCrash, quiesceFallbackNote(err)
						if err = e.saveSnapshotUnderLock(ctx, j, true); err != nil {
							return result, err
						}
						continue
					}
				}
				if cleanupErr := e.removeSnapshotPreparedOutputs(ctx, *j.Snapshot); cleanupErr != nil {
					return e.snapshotAttention(ctx, j, errors.Join(err, cleanupErr))
				}
				return e.failSnapshotBeforeEffects(ctx, j, settle, err)
			}
			if digestErr != nil {
				return e.snapshotAttention(ctx, j, errors.Join(err, digestErr))
			}
		}
		blocked := errors.Join(observeErr, absentErr)
		if absentErr == nil && !stillAbsent {
			blocked = errors.Join(blocked, errors.New("native snapshot metadata is present after create failure"))
		}
		if blocked != nil {
			return e.snapshotAttention(ctx, j, errors.Join(err, blocked))
		}
		return e.snapshotAttention(ctx, j, err)
	}
	_, currentRaw, _, observed, err = e.reconcileSnapshotHeads(ctx, j)
	if err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	match, digestErr := snapshotObservationMatchesHash(observed, afterHash)
	if digestErr != nil || !match {
		if digestErr != nil {
			return e.snapshotAttention(ctx, j, digestErr)
		}
		return e.snapshotAttention(ctx, j, errors.New("native snapshot disk heads differ from the atomic expected projection"))
	}
	nativeHash, err := managedSnapshotXMLDigest(ctx, vmID, managedSnapshotNativeName(command.OperationID), *j.Snapshot)
	if err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	j.Snapshot.ObservedAfter = cloneSnapshotObservation(&observed)
	j.Snapshot.NativeXMLSHA256 = nativeHash
	j.Disks, j.DiskChains = snapshotProjection(*j.Snapshot, true)
	j.Domain = append([]byte(nil), currentRaw...)
	j.RecoveryStage, j.RecoveryOutcome, j.Stage = "completed", "completed", "snapshot-completed"
	j.Result.Status, j.Result.Error = "pending", ""
	if err = e.saveSnapshotUnderLock(ctx, j, true); err != nil {
		return result, err
	}
	if err = e.publishSnapshotCurrent(ctx, j, currentRaw); err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	return e.settleSnapshot(ctx, j, settle)
}

func (e *ManagedEngine) removePreflightSnapshot(ctx context.Context, operationID string) error {
	bounded, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	global, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(bounded)
	if err != nil {
		return err
	}
	defer unlock(global)
	path := filepath.Join(e.stateDir, operationID+".json")
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return syncManagedDir(e.stateDir)
	} else if err != nil {
		return err
	}
	j, err := e.readJournal(operationID + ".json")
	if err != nil || j.RecoveryStage != "preflight" || j.RecoveryReservation != nil {
		return errors.New("snapshot preflight fence is no longer safely removable")
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncManagedDir(e.stateDir)
}

// managedSnapshotProbe runs a read-only libvirt query. A query libvirt never answered
// (daemon or socket unreachable, client timed out or killed) proves nothing about the VM, so it
// is ErrOwnershipUnconfirmed and retryable. libvirt's own answer, such as "Domain not found" or
// "Domain snapshot not found", is final and stays a plain error.
func managedSnapshotProbe(ctx context.Context, args ...string) ([]byte, error) {
	b, err := managedVirsh(ctx, args...)
	if err != nil {
		if libvirtQueryUnanswered(err) {
			return nil, errors.Join(ErrOwnershipUnconfirmed, err)
		}
		return nil, err
	}
	return b, nil
}

// libvirtUnansweredMarkers are the last-line reasons virsh prints when it could not reach
// libvirtd or the connection broke mid-query (LC_ALL=C).
var libvirtUnansweredMarkers = []string{
	"failed to connect", "cannot recv data", "cannot write data", "end of file while reading data",
	"connection refused", "connection reset", "broken pipe", "client socket is closed", "timed out",
}

func libvirtQueryUnanswered(err error) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() < 0 {
		return true // virsh did not run to completion: it could not start or was killed on timeout
	}
	text := strings.ToLower(err.Error())
	return slices.ContainsFunc(libvirtUnansweredMarkers, func(marker string) bool { return strings.Contains(text, marker) })
}

// snapshotPreflightRetryWindow bounds how long a preflight journal that cannot confirm the VM
// state keeps fencing it. No native effect exists before the intent is saved, so once the window
// has passed the next attempt drops the journal like a refusal instead of re-driving it forever.
const snapshotPreflightRetryWindow = 15 * time.Minute

func (e *ManagedEngine) snapshotPreflightExpired(operationID string) bool {
	j, err := e.readJournal(operationID + ".json")
	return err == nil && j.RecoveryStage == "preflight" && !j.Result.ObservedAt.IsZero() && time.Since(j.Result.ObservedAt) > snapshotPreflightRetryWindow
}

func (e *ManagedEngine) failSnapshotPreflight(ctx context.Context, result protocol.Result, operationID string, cause error) (protocol.Result, error) {
	if errors.Is(cause, ErrOwnershipUnconfirmed) {
		if !e.snapshotPreflightExpired(operationID) {
			// Transient (for example a libvirt restart): keep the preflight journal so the same ID re-drives.
			result.Status, result.Error = "needs_attention", "Core cannot confirm the VM's state yet and kept this task; retry it ("+cause.Error()+")"
			return result, nil
		}
		cause = fmt.Errorf("the VM state could not be confirmed within %s, so Core dropped this operation; start it again (%w)", snapshotPreflightRetryWindow, cause)
	}
	if cleanupErr := e.removePreflightSnapshot(ctx, operationID); cleanupErr != nil {
		result.Status, result.Error = "needs_attention", errors.Join(cause, cleanupErr).Error()
	} else {
		result.Error = cause.Error()
	}
	return result, nil
}

// PreReservationSnapshotInfo identifies an unresolved snapshot journal on this host that has
// never received a master reservation (preflight or local-intent) and therefore has no native
// libvirt or disk effects.
type PreReservationSnapshotInfo struct {
	OperationID   string
	Kind          string
	Stage         string
	IntentSHA256  string
	JournalSHA256 string
}

// PreReservationSnapshot returns vmID's unresolved pre-reservation snapshot journal, if any.
// If vmID has any already-reserved snapshot journal, it returns ok=false.
func (e *ManagedEngine) PreReservationSnapshot(vmID string) (PreReservationSnapshotInfo, bool, error) {
	if !uuidPattern.MatchString(vmID) {
		return PreReservationSnapshotInfo{}, false, nil
	}
	js, err := e.journals()
	if err != nil {
		return PreReservationSnapshotInfo{}, false, err
	}
	var found *managedJournal
	for i := range js {
		j := &js[i]
		if (j.Command.Kind != "snapshot-create" && j.Command.Kind != "snapshot-revert" && j.Command.Kind != "snapshot-delete") ||
			j.RecoverySettled || j.Command.VM == nil || j.Command.VM.ID != vmID {
			continue
		}
		if !snapshotPreReservation(*j) {
			return PreReservationSnapshotInfo{}, false, nil
		}
		found = j
	}
	if found == nil {
		return PreReservationSnapshotInfo{}, false, nil
	}
	info := PreReservationSnapshotInfo{
		OperationID: found.Command.OperationID,
		Kind:        found.Command.Kind,
		Stage:       found.RecoveryStage,
	}
	if found.RecoveryStage == "local-intent" {
		raw, err := os.ReadFile(filepath.Join(e.stateDir, found.Command.OperationID+".json"))
		if err != nil {
			return PreReservationSnapshotInfo{}, false, err
		}
		sum := sha256.Sum256(raw)
		info.JournalSHA256 = hex.EncodeToString(sum[:])
		switch found.Command.Kind {
		case "snapshot-create":
			if found.Snapshot == nil {
				return PreReservationSnapshotInfo{}, false, errors.New("snapshot local intent lacks its record")
			}
			info.IntentSHA256, err = managedSnapshotIntentDigest(found.Command, *found.Snapshot)
		case "snapshot-revert":
			if found.SnapshotRevert == nil {
				return PreReservationSnapshotInfo{}, false, errors.New("snapshot revert local intent lacks its record")
			}
			info.IntentSHA256, err = managedSnapshotRevertIntentDigest(found.Command, *found.SnapshotRevert)
		case "snapshot-delete":
			if found.SnapshotDelete == nil {
				return PreReservationSnapshotInfo{}, false, errors.New("snapshot delete local intent lacks its record")
			}
			info.IntentSHA256, err = managedSnapshotDeleteIntentDigest(found.Command, *found.SnapshotDelete)
		}
		if err != nil {
			return PreReservationSnapshotInfo{}, false, err
		}
	}
	return info, true, nil
}

// AbortPreReservationSnapshot removes a preflight or local-intent snapshot journal for vmID
// after verifying that no reservation was persisted and no native snapshot effects exist.
// confirm cancels any matching master reservation while the VM lock excludes a snapshot retry.
func (e *ManagedEngine) AbortPreReservationSnapshot(ctx context.Context, vmID, operationID string, confirm func(PreReservationSnapshotInfo) error) error {
	if e == nil || e.stateDir == "" || !uuidPattern.MatchString(vmID) || !protocol.ValidSnapshotOperationID(operationID) {
		return errors.New("invalid pre-reservation snapshot identity")
	}
	if _, err := os.Stat(e.stateDir); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	// Match snapshot operation lock order: per-VM snapshot lock -> inFlight -> global Engine lock.
	vmLock, err := tryManagedSnapshotOperationLock(ctx, e.stateDir, vmID)
	if err != nil {
		return err
	}
	defer managedSnapshotUnlock(vmLock)
	inFlight.Lock()
	if inFlight.ids[operationID] {
		inFlight.Unlock()
		return errors.New("snapshot operation is already running")
	}
	inFlight.ids[operationID] = true
	inFlight.Unlock()
	defer func() {
		inFlight.Lock()
		delete(inFlight.ids, operationID)
		inFlight.Unlock()
	}()
	// Re-read under the VM lock. Never hold the global journal lock across the peer request.
	pre, ok, err := e.PreReservationSnapshot(vmID)
	if err != nil {
		return err
	}
	if !ok || pre.OperationID != operationID {
		return errors.New("snapshot journal is no longer a removable pre-reservation intent")
	}
	if err := confirm(pre); err != nil {
		return err
	}
	path := filepath.Join(e.stateDir, operationID+".json")
	global, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(global)
	j, err := e.readJournal(operationID + ".json")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if j.Command.VM == nil || j.Command.VM.ID != vmID || !snapshotPreReservation(j) {
		return errors.New("snapshot journal is no longer a removable pre-reservation intent")
	}
	if j.RecoveryStage == "local-intent" && j.Command.Kind == "snapshot-create" {
		if j.Snapshot == nil {
			return errors.New("snapshot local intent lacks its record")
		}
		absent, err := managedSnapshotAbsent(ctx, j.Command.VM.ID, managedSnapshotNativeName(j.Command.OperationID))
		if err != nil || !absent {
			if err == nil {
				err = errors.New("native snapshot presence is ambiguous")
			}
			return err
		}
		if err := snapshotOutputHeadsAbsent(*j.Snapshot); err != nil {
			return err
		}
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncManagedDir(e.stateDir)
}

// abortSnapshotLocalIntent removes a local-intent journal that never received a master
// reservation. Leaving needs_attention here permanently fences the VM; no native effects
// exist yet, so the operator can submit a new request after the refusal is reported.
// A reservation the master may have saved is the exception: dropping the intent would
// strand the master's copy, so the intent stays and the caller re-drives the exact request.
func (e *ManagedEngine) abortSnapshotLocalIntent(ctx context.Context, j managedJournal, cause error) (protocol.Result, error) {
	if errors.Is(cause, ErrSnapshotReservationUnconfirmed) {
		return e.snapshotAttention(ctx, j, errors.New("the cluster master has not confirmed the snapshot reservation; Core keeps this operation and retries it, or repeat the same operation ID once the cluster master and members are reachable ("+cause.Error()+")"))
	}
	result := protocol.Result{OperationID: j.Command.OperationID, Status: "failed", Error: cause.Error(), ObservedAt: time.Now().UTC()}
	if j.RecoveryReservation != nil || j.RecoverySettled || j.RecoveryStage != "local-intent" {
		return e.snapshotAttention(ctx, j, errors.Join(cause, errors.New("snapshot journal is not a removable local intent")))
	}
	if j.Command.Kind == "snapshot-create" {
		if j.Snapshot == nil {
			return e.snapshotAttention(ctx, j, errors.Join(cause, errors.New("snapshot local intent lacks its record")))
		}
		absent, err := managedSnapshotAbsent(ctx, j.Command.VM.ID, managedSnapshotNativeName(j.Command.OperationID))
		if err != nil || !absent {
			if err == nil {
				err = errors.New("native snapshot presence is ambiguous")
			}
			return e.snapshotAttention(ctx, j, errors.Join(cause, err))
		}
		if err := snapshotOutputHeadsAbsent(*j.Snapshot); err != nil {
			return e.snapshotAttention(ctx, j, errors.Join(cause, err))
		}
	}
	path := filepath.Join(e.stateDir, j.Command.OperationID+".json")
	global, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return e.snapshotAttention(ctx, j, errors.Join(cause, err))
	}
	defer unlock(global)
	latest, err := e.readJournal(j.Command.OperationID + ".json")
	if err != nil {
		return e.snapshotAttention(ctx, j, errors.Join(cause, err))
	}
	if latest.RecoveryReservation != nil || latest.RecoverySettled || latest.RecoveryStage != "local-intent" {
		return e.snapshotAttention(ctx, j, errors.Join(cause, errors.New("snapshot local intent changed before abort")))
	}
	if err := os.Remove(path); err != nil {
		return e.snapshotAttention(ctx, j, errors.Join(cause, err))
	}
	if err := syncManagedDir(e.stateDir); err != nil {
		result.Status, result.Error = "needs_attention", errors.Join(cause, err).Error()
		return result, nil
	}
	return result, nil
}

func snapshotProjection(record managedSnapshotRecord, after bool) ([]string, [][]string) {
	observation := record.Before
	if after {
		observation = record.ExpectedAfter
	}
	disks := make([]string, len(observation.Disks))
	chains := make([][]string, len(observation.Disks))
	for i, disk := range observation.Disks {
		disks[i] = disk.Source
		chains[i] = append([]string(nil), disk.Layers...)
	}
	return disks, chains
}

func snapshotOutputHeadsAbsent(record managedSnapshotRecord) error {
	if snapshotPrecreatesOverlays(record) {
		return nil
	}
	for _, disk := range record.ExpectedAfter.Disks {
		if _, err := os.Lstat(disk.Source); !errors.Is(err, fs.ErrNotExist) {
			if err == nil {
				return errors.New("snapshot output disk exists without matching native metadata; inspect it on the host")
			}
			return err
		}
	}
	return nil
}

func managedSnapshotResumeAction(stage string, before, after, metadataPresent, metadataAbsent, outputHeadsAbsent bool) string {
	if after && metadataPresent {
		return "complete"
	}
	if before && metadataAbsent && outputHeadsAbsent {
		switch stage {
		case "reserved":
			return "create"
		case "native":
			return "failed-before-effects"
		}
	}
	return "needs-attention"
}

func cloneSnapshotObservation(observation *managedSnapshotObservation) *managedSnapshotObservation {
	if observation == nil {
		return nil
	}
	clone := *observation
	clone.Disks = make([]managedSnapshotDiskObservation, len(observation.Disks))
	for i, disk := range observation.Disks {
		clone.Disks[i] = disk
		clone.Disks[i].Layers = append([]string(nil), disk.Layers...)
	}
	return &clone
}

func cloneManagedSnapshotRecord(record *managedSnapshotRecord) *managedSnapshotRecord {
	if record == nil {
		return nil
	}
	clone := *record
	clone.Before = *cloneSnapshotObservation(&record.Before)
	clone.ExpectedAfter = *cloneSnapshotObservation(&record.ExpectedAfter)
	clone.ObservedAfter = cloneSnapshotObservation(record.ObservedAfter)
	clone.Firmware = append([]managedSnapshotFirmwareArtifact(nil), record.Firmware...)
	clone.StorageDependencies = append([]managedSnapshotStorageDependency(nil), record.StorageDependencies...)
	clone.Dependencies = cloneSnapshotDependencies(record.Dependencies)
	for i := range clone.Firmware {
		clone.Firmware[i].SourceManifest = cloneManagedSnapshotManifest(record.Firmware[i].SourceManifest)
		clone.Firmware[i].SnapshotManifest = cloneManagedSnapshotManifest(record.Firmware[i].SnapshotManifest)
	}
	return &clone
}

func cloneSnapshotDependencies(value *protocol.ClusterVMSnapshotDependencies) *protocol.ClusterVMSnapshotDependencies {
	if value == nil {
		return nil
	}
	clone := *value
	clone.StorageIDs = append([]string{}, value.StorageIDs...)
	clone.NetworkIDs = append([]string{}, value.NetworkIDs...)
	clone.MediaIDs = append([]string{}, value.MediaIDs...)
	return &clone
}

func cloneManagedSnapshotManifest(manifest managedSnapshotFileManifest) managedSnapshotFileManifest {
	manifest.Files = append([]managedSnapshotFileMetadata(nil), manifest.Files...)
	return manifest
}

func (e *ManagedEngine) saveSnapshotUnderLock(ctx context.Context, j managedJournal, checkFence bool) error {
	global, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(global)
	js, err := e.journals()
	if err != nil {
		return err
	}
	old, exists := managedSnapshotPoints(js, j.Command.OperationID)
	if !exists || !reflect.DeepEqual(old.Command, j.Command) || old.RecoverySettled {
		return errors.New("snapshot journal changed during operation")
	}
	if checkFence {
		if err = recoveryReservationRefusal(js, j.Command); err != nil {
			return err
		}
	}
	return e.saveSnapshotJournal(j)
}

func (e *ManagedEngine) reconcileSnapshotHeads(ctx context.Context, j managedJournal) (managedJournal, []byte, managedDomain, managedSnapshotObservation, error) {
	js, err := e.journals()
	if err != nil {
		return managedJournal{}, nil, managedDomain{}, managedSnapshotObservation{}, err
	}
	current, err := managedCurrent(js, j.Command.VM.ID)
	if err != nil || !reflect.DeepEqual(current.Command.VM, j.Command.VM) {
		return managedJournal{}, nil, managedDomain{}, managedSnapshotObservation{}, errors.New("managed VM definition changed during snapshot recovery")
	}
	// Use the before or after projection only to validate whichever exact head state is
	// currently visible; a third projection remains ambiguous and is never native-mutated.
	for _, projection := range []managedSnapshotObservation{j.Snapshot.Before, j.Snapshot.ExpectedAfter} {
		candidate := current
		candidate.Disks = make([]string, len(projection.Disks))
		candidate.DiskChains = make([][]string, len(projection.Disks))
		candidate.Domain = append([]byte(nil), current.Domain...)
		for i, disk := range projection.Disks {
			candidate.Disks[i], candidate.DiskChains[i] = disk.Source, append([]string(nil), disk.Layers...)
		}
		// The guest may have stopped since the capture was planned (a host restart).
		state, _ := managedSnapshotProbe(ctx, "domstate", j.Command.VM.ID)
		running := strings.TrimSpace(string(state)) == "running"
		// The observation below also checks a running guest's live heads.
		raw, dumpErr := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
		if dumpErr != nil {
			return managedJournal{}, nil, managedDomain{}, managedSnapshotObservation{}, errors.New("cannot read the VM's saved settings while checking the snapshot")
		}
		var domain managedDomain
		if xml.Unmarshal(raw, &domain) != nil || verifyManagedDiskHeads(domain, candidate.Targets, candidate.Disks) != nil {
			continue
		}
		candidate.Domain = append([]byte(nil), raw...)
		observation, observedDomain, observedRaw, observeErr := e.observeManagedSnapshot(ctx, js, candidate, running)
		if observeErr == nil && observation.DefinitionSHA256 == projection.DefinitionSHA256 {
			return candidate, observedRaw, observedDomain, observation, nil
		}
	}
	return managedJournal{}, nil, managedDomain{}, managedSnapshotObservation{}, errors.New("VM disk state differs from both the before and expected snapshot projections")
}

func (e *ManagedEngine) confirmSnapshotSources(ctx context.Context, j managedJournal) error {
	if err := snapshotOutputHeadsAbsent(*j.Snapshot); err != nil {
		return err
	}
	_, _, _, observation, err := e.reconcileSnapshotHeads(ctx, j)
	if err != nil {
		return err
	}
	before, err := snapshotObservationDigest(j.Snapshot.Before)
	if err != nil {
		return err
	}
	got, err := snapshotObservationDigest(observation)
	if err != nil {
		return err
	}
	if before != got {
		return errors.New("VM disk state changed immediately before native snapshot creation")
	}
	return nil
}

func (e *ManagedEngine) ensureSnapshotFirmwareCopies(ctx context.Context, j *managedJournal) error {
	for i := range j.Snapshot.Firmware {
		artifact := &j.Snapshot.Firmware[i]
		manifest, err := managedSnapshotManifest(ctx, artifact.SnapshotPath)
		if err != nil {
			return err
		}
		if manifest.Exists {
			if !snapshotManifestsEqual(manifest, artifact.SourceManifest) {
				return errors.New("existing firmware snapshot copy differs from its source")
			}
			artifact.SnapshotManifest = manifest
			continue
		}
		copy, err := copyManagedSnapshotFirmware(ctx, artifact.SourcePath, artifact.SnapshotPath)
		if err == nil && !snapshotManifestsEqual(copy, artifact.SourceManifest) {
			err = errSnapshotFirmwareChanged
		}
		if err != nil {
			// Nothing was at the destination before this copy, so whatever is there now is its own.
			return errors.Join(err, removeFirmwareState(ctx, artifact.SnapshotPath))
		}
		artifact.SnapshotManifest = copy
	}
	return nil
}

// errSnapshotFirmwareChanged is a running guest writing its firmware variables or TPM state while
// Core captured them: a copy would not be the guest's state at the capture.
var errSnapshotFirmwareChanged = errors.New("the VM's firmware variables or TPM state changed while the snapshot was taken; take the snapshot again")

// snapshotFirmwareUnchanged confirms the VM's firmware state is still the state the intent recorded.
func snapshotFirmwareUnchanged(ctx context.Context, record managedSnapshotRecord) error {
	for _, artifact := range record.Firmware {
		manifest, err := managedSnapshotManifest(ctx, artifact.SourcePath)
		if err != nil {
			return err
		}
		if !snapshotManifestsEqual(manifest, artifact.SourceManifest) {
			return errSnapshotFirmwareChanged
		}
	}
	return nil
}

func (e *ManagedEngine) removeSnapshotFirmwareCopies(ctx context.Context, record managedSnapshotRecord) error {
	for _, artifact := range record.Firmware {
		if nvramVolume(artifact.SnapshotPath) {
			// An interrupted copy is left under its partial name only.
			if err := lvmRemoveVolume(ctx, nvramCopyPartial(artifact.SnapshotPath)); err != nil {
				return err
			}
		} else if tpmContainer(artifact.SnapshotPath) {
			if err := removeTPMContainer(ctx, nvramCopyPartial(artifact.SnapshotPath)); err != nil {
				return err
			}
		}
		manifest, err := managedSnapshotManifest(ctx, artifact.SnapshotPath)
		if err != nil {
			return err
		}
		if !manifest.Exists {
			continue
		}
		if !snapshotManifestsEqual(manifest, artifact.SourceManifest) {
			return errors.New("snapshot firmware artifact differs from its reserved source")
		}
		if err = removeFirmwareState(ctx, artifact.SnapshotPath); err != nil {
			return err
		}
	}
	return nil
}

// removeFirmwareState removes the firmware state at path: an NVRAM volume, a TPM container, or
// a file or directory. State that no longer exists is already removed.
func removeFirmwareState(ctx context.Context, path string) error {
	switch {
	case nvramVolume(path):
		return lvmRemoveVolume(ctx, path)
	case tpmContainer(path):
		return removeTPMContainer(ctx, path)
	}
	if err := os.RemoveAll(path); err != nil {
		return err
	}
	return syncManagedDir(filepath.Dir(path))
}

// snapshotAgentTimeout is the libvirt timeout, in seconds, of one guest-agent call. A healthy
// agent answers in milliseconds.
const snapshotAgentTimeout = "5"

// guestAgentAnswers pings the guest agent now. Only a ping answered just before the freeze
// says the agent can quiesce the guest.
func guestAgentAnswers(ctx context.Context, vmID string) bool {
	out, err := managedVirsh(ctx, "qemu-agent-command", "--timeout", snapshotAgentTimeout, vmID, `{"execute":"guest-ping"}`)
	return err == nil && strings.Contains(string(out), `"return"`)
}

const (
	snapshotThawBound    = 45 * time.Second
	snapshotThawAttempts = 3
)

var snapshotThawRetryDelay = time.Second
var errGuestFrozen = errors.New("the guest's filesystems are frozen")

// ThawInterruptedSnapshots runs once at startup. Only the local guest can
// confirm a freeze. Its thaw must not wait for storage or the cluster master.
func (e *ManagedEngine) ThawInterruptedSnapshots(ctx context.Context, clusterID, hostID string) {
	ctx, cancel := context.WithTimeout(ctx, snapshotThawBound)
	defer cancel()
	js, err := e.journals()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("could not check interrupted snapshot freezes: %v", err)
	}
	for _, j := range js {
		vm := j.Command.VM
		if j.RecoveryStage != "native" || j.RecoverySettled || j.Snapshot == nil || j.Snapshot.Capture != protocol.SnapshotCaptureQuiesced ||
			vm == nil || vm.ClusterID != clusterID || vm.HostID != hostID {
			continue
		}
		current, err := managedCurrent(js, vm.ID)
		if err != nil || !reflect.DeepEqual(current.Command.VM, vm) {
			continue
		}
		lock, err := tryManagedSnapshotOperationLock(ctx, e.stateDir, vm.ID)
		if err != nil {
			continue
		}
		if state, _ := ManagedVMState(ctx, vm.ID); state == "running" && checkGuestThawed(ctx, vm.ID) == errGuestFrozen {
			if err := confirmGuestThawed(ctx, vm.ID); err != nil {
				log.Printf("could not confirm thaw of VM %s after its interrupted snapshot: %v", vm.ID, err)
			}
		}
		managedSnapshotUnlock(lock)
	}
}

func checkGuestThawed(ctx context.Context, vmID string) error {
	out, err := managedVirsh(ctx, "qemu-agent-command", "--timeout", snapshotAgentTimeout, vmID, `{"execute":"guest-fsfreeze-status"}`)
	if err != nil {
		return err
	}
	var reply struct{ Return string }
	if err := json.Unmarshal(out, &reply); err != nil {
		return err
	}
	switch reply.Return {
	case "thawed":
		return nil
	case "frozen":
		return errGuestFrozen
	default:
		return errors.New("the guest agent does not report the filesystems thawed")
	}
}

// confirmGuestThawed thaws the guest's filesystems and returns nil only once the guest agent
// reports them thawed. It gives up after snapshotThawAttempts or snapshotThawBound.
func confirmGuestThawed(ctx context.Context, vmID string) error {
	ctx, cancel := context.WithTimeout(ctx, snapshotThawBound)
	defer cancel()
	var last error
	for attempt := range snapshotThawAttempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return errors.Join(last, ctx.Err())
			case <-time.After(snapshotThawRetryDelay):
			}
		}
		if _, last = managedVirsh(ctx, "domfsthaw", vmID); last != nil {
			continue
		}
		if last = checkGuestThawed(ctx, vmID); last == nil {
			return nil
		}
	}
	return last
}

// quiesceFailure reports whether a failed quiesced create failed in the guest agent's freeze:
// libvirt names the agent in every such error ("guest agent command failed: unable to execute QEMU
// agent command 'guest-fsfreeze-freeze': ...", "Guest agent is not responding: ..."). Any other
// failure would fail the same way without --quiesce, so it is not retried as a crash capture.
func quiesceFailure(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "guest agent") || strings.Contains(msg, "qemu agent") || strings.Contains(msg, "fsfreeze")
}

// quiesceFallbackNote is the catalog note of a quiesced capture that fell back to crash: the
// error libvirt gave, as one bounded line.
func quiesceFallbackNote(cause error) string {
	reason := cause.Error()
	if _, after, ok := strings.Cut(reason, "error: "); ok {
		reason = after
	}
	note := strings.Join(strings.Fields("Quiesce failed, took a crash-consistent capture: "+reason), " ")
	if len(note) > protocol.SnapshotCaptureNoteLimit {
		note = strings.ToValidUTF8(note[:protocol.SnapshotCaptureNoteLimit], "")
	}
	return note
}

func (e *ManagedEngine) runNativeSnapshot(ctx context.Context, j managedJournal) error {
	args := []string{"snapshot-create-as", j.Command.VM.ID, managedSnapshotNativeName(j.Command.OperationID)}
	if j.Command.Snapshot.Description != "" {
		args = append(args, "--description", j.Command.Snapshot.Description)
	}
	args = append(args, "--disk-only", "--atomic")
	if j.Snapshot.Capture == protocol.SnapshotCaptureQuiesced {
		args = append(args, "--quiesce")
	}
	precreated := snapshotPrecreatesOverlays(*j.Snapshot)
	if precreated {
		args = append(args, "--reuse-external")
	}
	for _, disk := range j.Snapshot.ExpectedAfter.Disks {
		spec := disk.Target + ",snapshot=external"
		if precreated {
			spec += ",driver=qcow2"
		}
		if _, _, ok := lvmVolumeOf(disk.Source); ok {
			spec += ",stype=block"
		}
		args = append(args, "--diskspec", spec+",file="+disk.Source)
	}
	writable := make(map[string]bool, len(j.Snapshot.ExpectedAfter.Disks))
	for _, disk := range j.Snapshot.ExpectedAfter.Disks {
		writable[disk.Target] = true
	}
	for _, target := range snapshotReadonlyDiskTargets(j.Snapshot.BeforeDomain, writable) {
		args = append(args, "--diskspec", target+",snapshot=no")
	}
	began := time.Now()
	_, err := managedVirsh(ctx, args...)
	log.Printf("libvirt snapshot of VM %s (%s capture) took %s (error: %v)", j.Command.VM.ID, j.Snapshot.Capture, time.Since(began).Round(time.Millisecond), err)
	return err
}

// snapshotReadonlyDiskTargets returns CD-ROM and other non-writable disk targets from the
// captured before-domain so native create forces snapshot=no for them.
func snapshotReadonlyDiskTargets(beforeDomain []byte, writable map[string]bool) []string {
	var domain managedDomain
	if xml.Unmarshal(beforeDomain, &domain) != nil {
		return nil
	}
	targets := []string{}
	seen := map[string]bool{}
	for _, disk := range domain.Devices.Disks {
		if disk.Target.Dev == "" || seen[disk.Target.Dev] || writable[disk.Target.Dev] ||
			(disk.Readonly == nil && disk.Device != "cdrom") {
			continue
		}
		seen[disk.Target.Dev] = true
		targets = append(targets, disk.Target.Dev)
	}
	return targets
}

// withPlannedDomainState returns observed as a running capture planned it when the guest has
// since shut off, as after a host restart: a stopped guest is not an effect of the snapshot.
func withPlannedDomainState(before, observed managedSnapshotObservation) managedSnapshotObservation {
	if before.DomainState == "running" && observed.DomainState == "shut off" {
		observed.DomainState = "running"
	}
	return observed
}

func snapshotObservationDigestsMatch(left, right managedSnapshotObservation) (bool, error) {
	leftDigest, err := snapshotObservationDigest(left)
	if err != nil {
		return false, err
	}
	rightDigest, err := snapshotObservationDigest(right)
	if err != nil {
		return false, err
	}
	return leftDigest == rightDigest, nil
}

func snapshotObservationMatchesHash(observation managedSnapshotObservation, want string) (bool, error) {
	got, err := snapshotObservationDigest(observation)
	if err != nil {
		return false, err
	}
	return got == want, nil
}

func (e *ManagedEngine) publishSnapshotCurrent(ctx context.Context, j managedJournal, raw []byte) error {
	global, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(global)
	js, err := e.journals()
	if err != nil {
		return err
	}
	if err = recoveryReservationRefusal(js, j.Command); err != nil {
		return err
	}
	return e.updateSnapshotCurrentProjection(ctx, j, raw)
}

func (e *ManagedEngine) snapshotAttention(ctx context.Context, j managedJournal, cause error) (protocol.Result, error) {
	result := protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: cause.Error(), ObservedAt: time.Now().UTC()}
	if j.RecoveryStage == "completed" || j.RecoveryStage == "failed-before-effects" {
		// Terminal journal bytes are the master's settlement receipt identity. Keep them
		// immutable until an exact settlement ACK; changing even Result.Error would make
		// a lost-reply retry hash to a different receipt.
		return result, nil
	}
	j.Result = result
	bounded, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if ctx.Err() == nil {
		bounded = ctx
	}
	if err := e.saveSnapshotUnderLock(bounded, j, j.RecoveryReservation != nil); err != nil {
		return j.Result, errors.Join(cause, err)
	}
	return j.Result, nil
}

func (e *ManagedEngine) failSnapshotBeforeEffects(ctx context.Context, j managedJournal, settle func(context.Context, protocol.ClusterVMRecoveryEvidence) error, cause error) (protocol.Result, error) {
	absent, err := managedSnapshotAbsent(ctx, j.Command.VM.ID, managedSnapshotNativeName(j.Command.OperationID))
	if err != nil || !absent {
		if err == nil {
			err = errors.New("native snapshot presence is ambiguous")
		}
		return e.snapshotAttention(ctx, j, err)
	}
	if err := snapshotOutputHeadsAbsent(*j.Snapshot); err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	for _, artifact := range j.Snapshot.Firmware {
		manifest, err := managedSnapshotManifest(ctx, artifact.SnapshotPath)
		if err != nil || manifest.Exists {
			return e.snapshotAttention(ctx, j, errors.New("failed snapshot left firmware artifacts that require host reconciliation"))
		}
	}
	_, _, _, observation, err := e.reconcileSnapshotHeads(ctx, j)
	if err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	match, digestErr := snapshotObservationDigestsMatch(withPlannedDomainState(j.Snapshot.Before, observation), j.Snapshot.Before)
	if digestErr != nil || !match {
		return e.snapshotAttention(ctx, j, errors.Join(digestErr, errors.New("VM disk state is not unchanged after failed snapshot creation")))
	}
	j.Disks, j.DiskChains = snapshotProjection(*j.Snapshot, false)
	j.Snapshot.ObservedAfter = nil
	j.Snapshot.NativeXMLSHA256 = ""
	j.RecoveryStage, j.RecoveryOutcome, j.Stage = "failed-before-effects", "failed-before-effects", "snapshot-failed-before-effects"
	j.Result.Status, j.Result.Error = "pending", cause.Error()
	if err := e.saveSnapshotUnderLock(ctx, j, true); err != nil {
		return j.Result, err
	}
	return e.settleSnapshot(ctx, j, settle)
}

func (e *ManagedEngine) settleSnapshot(ctx context.Context, j managedJournal, settle func(context.Context, protocol.ClusterVMRecoveryEvidence) error) (protocol.Result, error) {
	if j.RecoveryReservation == nil || j.RecoveryStage != "completed" && j.RecoveryStage != "failed-before-effects" {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: "the cluster master has not finished recording this snapshot; retry it"}, nil
	}
	evidence, err := e.ClusterVMRecoveryEvidence(ctx, *j.RecoveryReservation)
	if err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	return e.settleSnapshotEvidence(ctx, j, evidence, settle)
}

func (e *ManagedEngine) settleSnapshotEvidence(ctx context.Context, j managedJournal, evidence protocol.ClusterVMRecoveryEvidence, settle func(context.Context, protocol.ClusterVMRecoveryEvidence) error) (protocol.Result, error) {
	if j.RecoveryReservation == nil || settle == nil || evidence.Reservation != *j.RecoveryReservation || evidence.Outcome != j.RecoveryOutcome || evidence.Valid() != nil {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: "the cluster master's record of this snapshot does not match this host's; retry it"}, nil
	}
	raw, err := readSmall(filepath.Join(e.stateDir, j.Command.OperationID+".json"), managedSnapshotJournalLimit)
	digest := sha256.Sum256(raw)
	if err != nil || hex.EncodeToString(digest[:]) != evidence.JournalSHA256 {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: "this host's snapshot record changed after the cluster master recorded it; retry it"}, nil
	}
	if err := settle(ctx, evidence); err != nil {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: "the cluster master has not confirmed this snapshot yet; retry it"}, nil
	}
	global, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: err.Error()}, nil
	}
	defer unlock(global)
	js, err := e.journals()
	if err != nil {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: err.Error()}, nil
	}
	latest, ok := managedSnapshotPoints(js, j.Command.OperationID)
	if !ok || latest.RecoveryReservation == nil || *latest.RecoveryReservation != *j.RecoveryReservation || latest.RecoveryStage != j.RecoveryStage {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: "this host's snapshot record changed before the cluster master confirmed it; retry it"}, nil
	}
	markSnapshotSettled(&latest)
	if err = e.saveSnapshotJournal(latest); err != nil {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: err.Error()}, nil
	}
	return latest.Result, nil
}

// markSnapshotSettled records an exact settlement acknowledgement on a terminal snapshot
// journal. A host adopting a moved VM applies it too, to the one journal the move's history
// carried before its owner saw the acknowledgement.
func markSnapshotSettled(j *managedJournal) {
	j.RecoverySettled = true
	j.Result.Status, j.Result.ObservedAt = "succeeded", time.Now().UTC()
	if j.RecoveryOutcome == "failed-before-effects" {
		j.Result.Status = "failed"
	} else {
		j.Result.Error = ""
	}
}
