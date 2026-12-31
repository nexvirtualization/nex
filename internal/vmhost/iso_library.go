// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const (
	maxISOScanDepth   = 4
	maxISOScanEntries = 4096
	maxISOScanFiles   = 512
	minISOBytes       = 32774
	isoMagicOffset    = 32769
	isoMagicHeader    = "CD001"
)

// storageSupportsISOScan reports whether a live storage registration can hold ISO files on a
// mounted filesystem.
func storageSupportsISOScan(s protocol.StorageRegistration) bool {
	if s.ID == "" || s.Tombstone {
		return false
	}
	if protocol.IsSharedLVM(s) || s.ZFSProvisioned {
		return false
	}
	return storageCapabilities(s).ISO && storageRegistrationPath(s) != ""
}

// ScanStorageMedia walks one live ISO-capable storage repository and returns every valid
// ISO-9660 file it finds. It skips symlinks, hidden dot-entries, and every Nex internal
// directory under nex/ other than nex/iso/. At depth 0 it scans nex/iso/ before user
// directories so large user trees cannot starve Nex-uploaded ISOs.
// exhaustive is false when the entry or file cap truncated the walk (callers must not
// treat a truncated scan as proof that absent ISOs were deleted).
func ScanStorageMedia(ctx context.Context, s protocol.StorageRegistration) ([]protocol.Media, bool, error) {
	if !storageSupportsISOScan(s) {
		return nil, false, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	root := storageRegistrationPath(s)
	canonicalRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, false, err
	}
	rootInfo, err := os.Stat(canonicalRoot)
	if err != nil {
		return nil, false, err
	}
	if !rootInfo.IsDir() {
		return nil, false, errors.New("storage root is not a directory")
	}
	// An unmounted share leaves its empty mount point behind, which must not read as a share
	// whose ISOs were all deleted.
	if !shareMounted(s) {
		return nil, false, errors.New("storage is not mounted")
	}

	var out []protocol.Media
	seenEntries := 0
	truncated := false

	var walk func(absDir, relDir string, depth int) error
	walk = func(absDir, relDir string, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := os.ReadDir(absDir)
		if err != nil {
			if depth == 0 {
				return err
			}
			// An unreadable user subdirectory does not hide the rest of the share, but the
			// scan no longer proves its absent ISOs were deleted.
			if !errors.Is(err, os.ErrNotExist) {
				truncated = true
			}
			return nil
		}
		if depth == 0 {
			// Prioritize nex/ (specifically nex/iso/) before user subdirectories so
			// large shares never starve Nex-uploaded ISOs behind alphabetical entries.
			slices.SortStableFunc(entries, func(a, b os.DirEntry) int {
				aNex := strings.EqualFold(a.Name(), protocol.NexShareDir)
				bNex := strings.EqualFold(b.Name(), protocol.NexShareDir)
				switch {
				case aNex && !bNex:
					return -1
				case !aNex && bNex:
					return 1
				default:
					return 0
				}
			})
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if seenEntries >= maxISOScanEntries || len(out) >= maxISOScanFiles {
				truncated = true
				return nil
			}
			seenEntries++

			name := entry.Name()
			if name == "" || strings.HasPrefix(name, ".") {
				continue
			}
			if entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			childAbs := filepath.Join(absDir, name)
			childRel := name
			if relDir != "" {
				childRel = path.Join(relDir, name)
			}

			if entry.IsDir() {
				if depth == 0 && strings.EqualFold(name, protocol.NexShareDir) {
					// Under nex/, only descend into nex/iso (case-insensitively for SMB).
					nexEntries, nErr := os.ReadDir(childAbs)
					if nErr != nil {
						if !errors.Is(nErr, os.ErrNotExist) {
							truncated = true
						}
						continue
					}
					for _, ne := range nexEntries {
						if err := ctx.Err(); err != nil {
							return err
						}
						if seenEntries >= maxISOScanEntries || len(out) >= maxISOScanFiles {
							truncated = true
							return nil
						}
						seenEntries++
						if ne.Type()&os.ModeSymlink != 0 || !ne.IsDir() {
							continue
						}
						if strings.EqualFold(ne.Name(), "iso") {
							if err := walk(filepath.Join(childAbs, ne.Name()), path.Join(childRel, ne.Name()), depth+2); err != nil {
								return err
							}
						}
					}
					continue
				}
				if depth+1 < maxISOScanDepth {
					if err := walk(childAbs, childRel, depth+1); err != nil {
						return err
					}
				}
				continue
			}

			// Only a regular file can be an ISO; opening a FIFO or device named .iso would block.
			if !entry.Type().IsRegular() || !strings.HasSuffix(strings.ToLower(name), ".iso") {
				continue
			}
			if !protocol.ValidISORelPath(childRel) {
				continue
			}
			size, err := inspectISOFile(ctx, childAbs)
			if errors.Is(err, errISOUnreadable) {
				truncated = true
			}
			if err != nil {
				continue
			}
			out = append(out, protocol.Media{
				ID:        protocol.MediaIDForFile(s.ID, childRel),
				ClusterID: s.ClusterID,
				HostID:    s.HostID,
				StorageID: s.ID,
				Name:      name,
				File:      childRel,
				SizeBytes: size,
				Status:    "succeeded",
			})
		}
		return nil
	}

	if err := walk(canonicalRoot, "", 0); err != nil {
		return nil, false, err
	}
	// A share that went away during the walk left its empty mount point to be read.
	if !shareMounted(s) {
		return nil, false, errors.New("storage is not mounted")
	}
	slices.SortFunc(out, compareMedia)
	return out, !truncated, nil
}

// ScanManagedMedia scans every live ISO-capable repository in storage and returns the discovered
// ISOs along with the IDs of repositories whose scan completed exhaustively without error.
func ScanManagedMedia(ctx context.Context, storage []protocol.StorageRegistration) ([]protocol.Media, []string) {
	sorted := slices.Clone(storage)
	slices.SortFunc(sorted, func(a, b protocol.StorageRegistration) int { return strings.Compare(a.ID, b.ID) })
	var media []protocol.Media
	var scanned []string
	for _, s := range sorted {
		if !storageSupportsISOScan(s) {
			continue
		}
		items, exhaustive, err := ScanStorageMedia(ctx, s)
		if err != nil {
			continue
		}
		if exhaustive {
			scanned = append(scanned, s.ID)
		}
		media = append(media, items...)
	}
	slices.SortFunc(media, compareMedia)
	return media, scanned
}

func compareMedia(a, b protocol.Media) int {
	if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
		return c
	}
	if c := strings.Compare(a.File, b.File); c != 0 {
		return c
	}
	return strings.Compare(a.ID, b.ID)
}

// errISOUnreadable marks an I/O failure, as opposed to a file that is simply not an ISO, so a
// scan that hit one is not treated as proof the file is gone.
var errISOUnreadable = errors.New("ISO could not be read")

// inspectISOFile validates that path is a regular non-symlink ISO-9660 file and returns its size.
func inspectISOFile(ctx context.Context, filePath string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	f, err := os.OpenFile(filePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ELOOP) {
			return 0, errors.New("ISO missing or replaced by a symlink")
		}
		return 0, errISOUnreadable
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, errISOUnreadable
	}
	if !info.Mode().IsRegular() || info.Size() < minISOBytes {
		return 0, errors.New("ISO is not a regular ISO-9660 file")
	}
	var magic [5]byte
	if _, err := f.ReadAt(magic[:], isoMagicOffset); err != nil {
		return 0, errISOUnreadable
	}
	if string(magic[:]) != isoMagicHeader {
		return 0, errors.New("the file is not an ISO image")
	}
	return info.Size(), nil
}

// verifyImportedISO checks a file an interrupted import may have published: an ISO-9660 file with
// the size and SHA-256 the import recorded (a download learns them as it runs).
func verifyImportedISO(ctx context.Context, j managedJournal) error {
	size, err := inspectISOFile(ctx, j.MediaPath)
	if err != nil {
		return err
	}
	m := *j.Command.Media
	if j.DownloadedMedia != nil {
		m = *j.DownloadedMedia
	}
	// A download records both before it publishes the file, and an upload carries both: without
	// them the file at that path cannot be shown to be this import's.
	if m.SizeBytes <= 0 || m.SHA256 == "" || size != m.SizeBytes {
		return errors.New("ISO size differs from the import")
	}
	f, err := os.OpenFile(j.MediaPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, &managedContextReader{ctx: ctx, r: f}); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return errors.New("ISO content differs from the import")
	}
	return nil
}

// verifyISOFile checks that filePath is a regular, non-symlink ISO-9660 file confined inside root.
func verifyISOFile(ctx context.Context, root, filePath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if root == "" || filePath == "" {
		return errors.New("ISO path is unavailable")
	}
	canonicalRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return errors.New("ISO storage root is unavailable")
	}
	info, err := os.Lstat(filePath)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("ISO missing or replaced by a symlink")
	}
	canonicalPath, err := filepath.EvalSymlinks(filePath)
	if err != nil {
		return errors.New("ISO missing or replaced by a symlink")
	}
	// The resolved path must be the very one asked for, which a scan reports (scans do not follow
	// directory symlinks): an intermediate symlink cannot lead outside the root, into a Nex
	// internal directory, or to another ISO under a stale ID.
	rel, err := filepath.Rel(canonicalRoot, canonicalPath)
	want, wantErr := filepath.Rel(root, filePath)
	if err != nil || wantErr != nil || rel != want || !protocol.ValidISORelPath(filepath.ToSlash(rel)) {
		return errors.New("ISO missing or replaced by a symlink")
	}
	_, err = inspectISOFile(ctx, canonicalPath)
	return err
}

// unlinkISOConfined walks from root to relPath's parent directory using O_NOFOLLOW|O_DIRECTORY
// at every step and unlinks the leaf via unlinkat, eliminating path-swap TOCTOU races on shared
// NFS/SMB mounts.
func unlinkISOConfined(root, relPath string) error {
	if root == "" || !protocol.ValidISORelPath(relPath) {
		return errors.New("invalid ISO path")
	}
	parts := strings.Split(relPath, "/")
	dirFD, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() {
		if dirFD >= 0 {
			_ = syscall.Close(dirFD)
		}
	}()
	for _, seg := range parts[:len(parts)-1] {
		nextFD, err := syscall.Openat(dirFD, seg, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return nil
			}
			return err
		}
		_ = syscall.Close(dirFD)
		dirFD = nextFD
	}
	leaf := parts[len(parts)-1]
	if err := syscall.Unlinkat(dirFD, leaf); err != nil && !errors.Is(err, syscall.ENOENT) {
		return err
	}
	_ = syscall.Fsync(dirFD)
	return nil
}

// storageRootMounted reports whether root is a mount point.
var storageRootMounted = func(root string) bool {
	var self, parent syscall.Stat_t
	return syscall.Stat(root, &self) == nil && syscall.Stat(filepath.Dir(root), &parent) == nil && self.Dev != parent.Dev
}

// shareMounted reports whether an NFS or SMB repository's share is mounted. Its folder may be a
// subfolder of the share, so the check is made on the mount point itself.
func shareMounted(s protocol.StorageRegistration) bool {
	kind := s.StorageKind()
	return (kind != protocol.StorageKindNFS && kind != protocol.StorageKindSMB) || storageRootMounted(remoteMountPath(s))
}

// SetStorageRootMounted replaces the mount-point check. Test packages call it from TestMain so a
// temporary directory stands in for a mounted share.
func SetStorageRootMounted(mounted func(root string) bool) {
	storageRootMounted = mounted
}

// isoStorageReadable reports whether path lies in a live ISO repository whose root is present and,
// for a remote repository, mounted: only then does the file's absence prove it is gone.
func isoStorageReadable(js []managedJournal, path string) bool {
	// Every repository holding the path must be: a local one can enclose a share's mount point.
	found := false
	for _, s := range storageProjection(js) {
		root := storageRegistrationPath(s)
		if !storageSupportsISOScan(s) || !strings.HasPrefix(path, root+string(os.PathSeparator)) {
			continue
		}
		if info, err := os.Stat(root); err != nil || !info.IsDir() || !shareMounted(s) {
			return false
		}
		found = true
	}
	return found
}

// mediaMonitor is the host's storage monitor. Its last scans let resolveMediaPath find an ISO by
// checking one file instead of walking every repository; nil until the agent starts one.
var mediaMonitor atomic.Pointer[StorageMonitor]

// cachedMediaStorage names the repository mediaID is on without touching storage when the host's
// monitor has scanned it, for a caller holding the operations lock: a hung share must not hold
// up a replay. Without a monitor it falls back to a scan.
func cachedMediaStorage(js []managedJournal, mediaID string) (string, bool) {
	if mediaID == "" {
		return "", false
	}
	if mediaMonitor.Load() == nil {
		media, _, _, err := resolveMediaPath(context.Background(), js, mediaID)
		return media.StorageID, err == nil
	}
	m, ok := cachedMedia(js, mediaID)
	return m.StorageID, ok
}

// cachedMediaPath is where the monitor last saw mediaID, without touching storage.
func cachedMediaPath(js []managedJournal, mediaID string) (string, bool) {
	m, ok := cachedMedia(js, mediaID)
	if !ok {
		return "", false
	}
	s, ok := storageProjection(js)[m.StorageID]
	return filepath.Join(storageRegistrationPath(s), filepath.FromSlash(m.File)), ok
}

// cachedMedia is the monitor's last sighting of mediaID, under the IDs this host's VMs use.
func cachedMedia(js []managedJournal, mediaID string) (protocol.Media, bool) {
	monitor := mediaMonitor.Load()
	if monitor == nil || mediaID == "" {
		return protocol.Media{}, false
	}
	var storages []protocol.StorageRegistration
	for _, s := range storageProjection(js) {
		if storageSupportsISOScan(s) {
			storages = append(storages, s)
		}
	}
	cached, _ := monitor.Media(storages)
	for _, m := range cached {
		if m.ID == mediaID {
			return m, true
		}
	}
	return protocol.Media{}, false
}

// resolveMediaPath locates mediaID across this host's live ISO-capable storage registrations.
func resolveMediaPath(ctx context.Context, js []managedJournal, mediaID string) (protocol.Media, string, string, error) {
	if mediaID == "" {
		return protocol.Media{}, "", "", errors.New("ISO is not available on this host")
	}
	storages := map[string]protocol.StorageRegistration{}
	for id, s := range storageProjection(js) {
		if storageSupportsISOScan(s) {
			storages[id] = s
		}
	}
	located := func(m protocol.Media) (protocol.Media, string, string, bool) {
		s, ok := storages[m.StorageID]
		if !ok || m.ID != mediaID || !shareMounted(s) {
			return m, "", "", false
		}
		root := storageRegistrationPath(s)
		return m, filepath.Join(root, filepath.FromSlash(m.File)), root, true
	}
	if monitor := mediaMonitor.Load(); monitor != nil {
		cached, _ := monitor.Media(slices.Collect(maps.Values(storages)))
		for _, m := range cached {
			if m, path, root, ok := located(m); ok && verifyISOFile(ctx, root, path) == nil {
				staleMediaScan(m.StorageID)
				return m, path, root, nil
			}
		}
	}
	// An ISO this host imported resolves from its journal even when a scan would stop short of it
	// (a share past the scan cap), under the same rule a scan applies: the file's path-derived ID.
	for _, j := range js {
		m := j.Command.Media
		if j.Command.Kind != "iso-import" || j.Result.Status != "succeeded" || m == nil || m.ID != mediaID || j.MediaPath == "" {
			continue
		}
		s, ok := storages[m.StorageID]
		if !ok || !shareMounted(s) {
			continue
		}
		root := storageRegistrationPath(s)
		rel, err := filepath.Rel(root, j.MediaPath)
		if err != nil || verifyISOFile(ctx, root, j.MediaPath) != nil {
			continue
		}
		rel = filepath.ToSlash(rel)
		info, err := os.Stat(j.MediaPath)
		if err != nil || protocol.MediaIDForFile(s.ID, rel) != mediaID {
			continue
		}
		// Described as a scan describes the file, never from the import's request.
		staleMediaScan(s.ID)
		return protocol.Media{
			ID:        mediaID,
			ClusterID: s.ClusterID,
			HostID:    s.HostID,
			StorageID: s.ID,
			Name:      filepath.Base(j.MediaPath),
			File:      rel,
			SizeBytes: info.Size(),
			Status:    "succeeded",
		}, j.MediaPath, root, nil
	}
	for _, id := range slices.Sorted(maps.Keys(storages)) {
		items, _, err := ScanStorageMedia(ctx, storages[id])
		if err != nil {
			continue
		}
		for _, m := range items {
			if m, path, root, ok := located(m); ok {
				staleMediaScan(id)
				return m, path, root, nil
			}
		}
	}
	return protocol.Media{}, "", "", errors.New("ISO is not available on this host")
}

// staleMediaScan marks the storage monitor's scan of storageID incomplete once an ISO on it is
// resolved for use: one found past the last scan is newer than it, and a scan already running may
// have missed the file (renamed, or not yet in place) and must not stand as proof the repository
// holds no ISO a VM uses. Only operations resolve ISOs, so this never keeps a scan from finishing.
func staleMediaScan(storageID string) {
	if monitor := mediaMonitor.Load(); monitor != nil {
		monitor.InvalidateMedia(storageID)
	}
}

// mediaSeenElsewhere names the ISOs the storage monitor last saw on a live repository other than
// storageID, so a repository that cannot be scanned blocks only on ISOs that may be its own.
func mediaSeenElsewhere(js []*managedJournal, storageID string) map[string]bool {
	out := map[string]bool{}
	monitor := mediaMonitor.Load()
	if monitor == nil {
		return out
	}
	var others []protocol.StorageRegistration
	for id, s := range storageProjectionShared(js) {
		if id != storageID && storageSupportsISOScan(s) {
			others = append(others, s)
		}
	}
	cached, _ := monitor.Media(others)
	for _, m := range cached {
		out[m.ID] = true
	}
	return out
}

// sameFileMediaRefusal refuses to remove the ISO at path while a VM or retained snapshot uses the
// same file under another ID: overlapping repositories (a share and a folder of it) name one file
// twice. It works from paths alone and touches no storage.
func sameFileMediaRefusal(js []managedJournal, mediaID, path string) error {
	ids := fileMediaIDs(js, path)
	shared := sharedJournalsOf(js)
	specs := retainedSnapshotSpecsShared(shared)
	for _, v := range currentDefinitionsShared(shared) {
		specs = append(specs, v)
	}
	for _, v := range specs {
		for _, id := range []string{v.MediaID, v.DriversMediaID} {
			if id != "" && id != mediaID && slices.Contains(ids, id) {
				return errors.New("ISO cannot be removed while attached to VM " + v.ID + " as ISO " + id)
			}
		}
	}
	return nil
}

// fileMediaIDs is every ID the file at path has: one for each live ISO repository whose folder
// holds it.
func fileMediaIDs(js []managedJournal, path string) []string {
	var out []string
	for _, s := range storageProjection(js) {
		if !storageSupportsISOScan(s) {
			continue
		}
		rel, err := filepath.Rel(storageRegistrationPath(s), path)
		if err != nil || !protocol.ValidISORelPath(filepath.ToSlash(rel)) {
			continue
		}
		out = append(out, protocol.MediaIDForFile(s.ID, filepath.ToSlash(rel)))
	}
	return out
}

// MediaAliases is id together with the other IDs the same ISO file has: a file in nested
// repositories has an ID on each, so a check for its users must look for all. known is false when they cannot all be named yet: repositories nest and the
// monitor has not seen the file.
func (e *ManagedEngine) MediaAliases(id string) (aliases []string, known bool) {
	out := []string{id}
	js, err := e.journals()
	if err != nil {
		// No journal at all holds no repository, so nothing nests.
		return out, errors.Is(err, os.ErrNotExist)
	}
	// The file, where the monitor last saw it or a removal or import recorded it, also has an ID
	// on each overlapping repository. One no complete scan of every repository finds is not there.
	path, ok := cachedMediaPath(js, id)
	if !ok {
		path, ok = journalMediaPath(js, id)
	}
	if ok {
		for _, other := range fileMediaIDs(js, path) {
			if !slices.Contains(out, other) {
				out = append(out, other)
			}
		}
	} else if isoRepositoriesNest(js) && !isoRepositoriesScanned(js) {
		return out, false
	}
	return out, true
}

// journalMediaPath is where a removal or a successful import of mediaID recorded its file.
func journalMediaPath(js []managedJournal, mediaID string) (string, bool) {
	for _, j := range js {
		removal := j.Command.Kind == "media-remove" && j.Command.ResourceLifecycle != nil && j.Command.ResourceLifecycle.ResourceID == mediaID
		imported := j.Command.Kind == "iso-import" && j.Result.Status == "succeeded" && j.Command.Media != nil && j.Command.Media.ID == mediaID
		if (removal || imported) && j.MediaPath != "" {
			return j.MediaPath, true
		}
	}
	return "", false
}

// isoRepositoriesScanned reports whether the monitor's last scan of every live ISO repository is
// complete.
func isoRepositoriesScanned(js []managedJournal) bool {
	monitor := mediaMonitor.Load()
	if monitor == nil {
		return false
	}
	var storages []protocol.StorageRegistration
	for _, s := range storageProjection(js) {
		if storageSupportsISOScan(s) {
			storages = append(storages, s)
		}
	}
	_, scanned := monitor.Media(storages)
	return len(scanned) == len(storages)
}

// isoRepositoriesNest reports whether one live ISO repository's folder holds another's, so one
// file can have an ID on each.
func isoRepositoriesNest(js []managedJournal) bool {
	var roots []string
	for _, s := range storageProjection(js) {
		if storageSupportsISOScan(s) {
			roots = append(roots, storageRegistrationPath(s))
		}
	}
	for _, a := range roots {
		for _, b := range roots {
			if strings.HasPrefix(b, a+string(os.PathSeparator)) {
				return true
			}
		}
	}
	return false
}
