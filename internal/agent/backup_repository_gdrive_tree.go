// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	driveStateName        = ".nex-state"
	drivePendingManifest  = "manifest.pending.json" // manifest.json until the point is committed
	driveClusterProperty  = "nexCluster"            // the cluster that aborted the upload
	driveOutcomeProperty  = "nexState"              // on the state file: how the point was decided
	driveManifestProperty = "nexManifest"           // SHA-256 of the point's manifest, on its folder and state file
	driveCommitted        = "committed"
	driveAborted          = "aborted"

	// driveSettled is an age at which Google surely lists a file. It is far over driveListingDelay
	// because it compares this host's clock with Google's.
	driveSettled = time.Hour
)

var (
	errDrivePointRemoved    = fmt.Errorf("%w: the backup's folder was removed from Google Drive", ErrBackupConflict)
	errDriveDecisionRemoved = fmt.Errorf("%w: the backup's %s file was removed from Google Drive", ErrBackupConflict, driveStateName)
)

// Keep a warm scan useful even when the whole repository does not fit. Once full,
// keep the files already cached rather than evicting them on every pass.
const (
	driveCacheBytes = 32 << 20
	driveCacheFiles = 8192
)

var driveContents = driveContentCache{files: map[driveContentKey]driveCachedFile{}}

type driveContentKey struct{ reference, root, id string }

type driveCachedFile struct {
	sha256 string
	raw    []byte
}

type driveContentCache struct {
	mu    sync.Mutex
	files map[driveContentKey]driveCachedFile
	bytes int
}

func (c *driveContentCache) load(key driveContentKey, digest string) ([]byte, bool) {
	c.mu.Lock()
	f, ok := c.files[key]
	c.mu.Unlock()
	if !ok || f.sha256 != digest {
		return nil, false
	}
	return bytes.Clone(f.raw), true
}

func (c *driveContentCache) store(key driveContentKey, digest string, raw []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bytes -= len(c.files[key].raw)
	delete(c.files, key)
	if len(c.files) < driveCacheFiles && c.bytes+len(raw) <= driveCacheBytes {
		c.files[key] = driveCachedFile{digest, bytes.Clone(raw)}
		c.bytes += len(raw)
	}
}

func (c *driveContentCache) forget(reference string) {
	c.prune(reference, nil)
}

func (c *driveContentCache) prune(reference string, seen map[string]time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, f := range c.files {
		if key.reference == reference && seen[key.id].IsZero() {
			c.bytes -= len(f.raw)
			delete(c.files, key)
		}
	}
}

// driveWaits holds, by file and its folder, the time from which a listing shows everything made before that
// file, once something had to wait for it. So this process waits once for the same trouble.
var driveWaits sync.Map

type driveWaitKey struct{ root, id, parent string }

// driveTree is a repository's folders and files as one listing gave them, kept in step with what its
// owner then writes. It is for one goroutine and one operation or session.
type driveTree struct {
	root     *driveRoot
	began    time.Time            // when the listing began
	seen     map[string]time.Time // when this tree first knew each file, by this host's clock
	children map[string][]driveFile
	decided  map[string]driveDecision // by point folder
	partial  bool                     // it holds one path only: a file that is not here can still exist
}

// driveDecision says whether a point folder is a backup. Undecided is the zero value.
type driveDecision struct {
	outcome string
	digest  string    // of the committed manifest
	state   driveFile // zero for a point copied here without its state file
}

func newDriveTree(ctx context.Context, root *driveRoot) (*driveTree, error) {
	t := &driveTree{root: root, seen: map[string]time.Time{}}
	return t, t.load(ctx)
}

// newDrivePath looks up only the folders on the way to dir, and what is in the last one and in the points among
// them. That takes a few requests however large the repository is.
func newDrivePath(ctx context.Context, root *driveRoot, dir string) (*driveTree, error) {
	t := &driveTree{root: root, began: root.c.env.now(), seen: map[string]time.Time{}, children: map[string][]driveFile{},
		decided: map[string]driveDecision{}, partial: true}
	at := []driveFile{{ID: root.id}}
	inside := at
	if dir != "" {
		segments := strings.Split(dir, "/")
		folders, err := root.Folders(ctx, segments)
		if err != nil {
			return nil, err
		}
		t.addListing(folders)
		inside = nil
		for i, segment := range segments {
			at, _ = t.named(at, segment)
			if i == len(segments)-1 || protocol.ValidBackupStoragePath(strings.Join(segments[:i+1], "/"), segment) {
				inside = append(inside, at...)
			}
		}
	}
	for len(inside) > 0 {
		files, err := root.Within(ctx, inside)
		if err != nil {
			return nil, err
		}
		t.addListing(files)
		inside, _ = t.named(inside, vmhost.BackupVolumesFolder)
	}
	_, err := root.Root(ctx) // not in the trash meanwhile
	return t, err
}

func (t *driveTree) now() time.Time { return t.root.c.env.now() }

func (t *driveTree) load(ctx context.Context) error {
	if err := t.list(ctx); err != nil {
		return err
	}
	// Google can list a new file before its folder. Without the folder a backup would look missing.
	var strays []driveFile
	for parent, files := range t.children {
		if _, known := t.seen[parent]; !known && parent != t.root.id {
			strays = append(strays, files...)
		}
	}
	if until := t.settledAt(true, strays...); !until.IsZero() {
		if err := t.wait(ctx, until); err != nil {
			return err
		}
		return t.list(ctx)
	}
	return nil
}

func (t *driveTree) list(ctx context.Context) error {
	if _, err := t.root.Root(ctx); err != nil {
		return err
	}
	began := t.now()
	files, err := t.root.List(ctx, "")
	if err != nil {
		return err
	}
	// The listing of a folder put in the trash meanwhile looks like an empty repository.
	if _, err := t.root.Root(ctx); err != nil {
		return err
	}
	before := t.seen
	t.began, t.seen, t.children, t.decided = began, map[string]time.Time{}, map[string][]driveFile{}, map[string]driveDecision{}
	t.addListing(files)
	for id, at := range before {
		if _, known := t.seen[id]; known {
			t.seen[id] = at
		}
	}
	driveContents.prune(t.root.c.credential.reference, t.seen)
	driveWaits.Range(func(key, until any) bool {
		if began.Sub(until.(time.Time)) >= driveSettled {
			driveWaits.CompareAndDelete(key, until)
		}
		return true
	})
	return nil
}

func compareDriveAge(a, b driveFile) int {
	return cmp.Or(a.Created.Compare(b.Created), cmp.Compare(a.ID, b.ID))
}

func compareDriveName(a, b driveFile) int {
	if a.Name != b.Name {
		return strings.Compare(a.Name, b.Name)
	}
	return compareDriveAge(a, b)
}

// Build the name index in bulk. Drive can return thousands of siblings newest first.
func (t *driveTree) addListing(files []driveFile) {
	for _, f := range files {
		t.seen[f.ID] = t.now()
		if len(f.Parents) == 1 {
			parent := f.Parents[0]
			t.children[parent] = append(t.children[parent], f)
		}
	}
	for _, siblings := range t.children {
		slices.SortFunc(siblings, compareDriveName)
	}
}

func (t *driveTree) add(f driveFile) {
	t.seen[f.ID] = t.now()
	if len(f.Parents) == 1 {
		siblings := t.children[f.Parents[0]]
		at, _ := slices.BinarySearchFunc(siblings, f, compareDriveName)
		t.children[f.Parents[0]] = slices.Insert(siblings, at, f)
	}
}

func (t *driveTree) refreshFolders(ctx context.Context, names []string) error {
	folders, err := t.root.Folders(ctx, names)
	if err != nil {
		return err
	}
	for _, f := range folders {
		if _, known := t.seen[f.ID]; !known {
			t.add(f)
		}
	}
	return nil
}

func (t *driveTree) remove(ctx context.Context, f driveFile) error {
	if err := t.root.Delete(ctx, f); err != nil {
		return err
	}
	for _, parent := range f.Parents {
		t.children[parent] = slices.DeleteFunc(t.children[parent], func(child driveFile) bool { return child.ID == f.ID })
	}
	return nil
}

func (t *driveTree) wait(ctx context.Context, until time.Time) error {
	if d := until.Sub(t.now()); d > 0 {
		return t.root.c.env.sleep(ctx, d)
	}
	return ctx.Err()
}

// settledAt is when a listing can be relied on to show everything made before the newest of files, or
// zero when this one already can. With once it counts from when any listing of this process first had to
// wait for the file, not from this tree's first.
func (t *driveTree) settledAt(once bool, files ...driveFile) (until time.Time) {
	for _, f := range files {
		if t.now().Sub(f.Created) >= driveSettled {
			continue
		}
		at := t.seen[f.ID].Add(driveListingDelay)
		if once {
			first, _ := driveWaits.LoadOrStore(driveWaitKey{t.root.id, f.ID, strings.Join(f.Parents, " ")}, at)
			at = first.(time.Time)
		}
		if at.After(t.began) && at.After(until) {
			until = at
		}
	}
	return until
}

// named returns the folders and the other files of one name in parents, oldest first.
func (t *driveTree) named(parents []driveFile, name string) (folders, files []driveFile) {
	for _, parent := range parents {
		siblings := t.children[parent.ID]
		at, _ := slices.BinarySearchFunc(siblings, name, func(f driveFile, name string) int {
			return strings.Compare(f.Name, name)
		})
		for _, f := range siblings[at:] {
			if f.Name != name {
				break
			}
			if f.MimeType == driveFolderType {
				folders = append(folders, f)
			} else {
				files = append(files, f)
			}
		}
	}
	slices.SortFunc(folders, compareDriveAge)
	slices.SortFunc(files, compareDriveAge)
	return folders, files
}

// folders returns every folder at dir: Google allows several of one name, and together they are one.
// Of a point's folders only the published one counts, once there is one.
func (t *driveTree) folders(ctx context.Context, dir string) ([]driveFile, error) {
	at := []driveFile{{ID: t.root.id}}
	if dir == "" || dir == "." {
		return at, nil
	}
	segments := strings.Split(dir, "/")
	for i, segment := range segments {
		folders, files := t.named(at, segment)
		if len(folders) == 0 && len(files) > 0 {
			return nil, fmt.Errorf("%w: %s is not a folder", ErrBackupConflict, dir)
		}
		if len(folders) == 0 {
			return nil, os.ErrNotExist
		}
		at = folders
		if protocol.ValidBackupStoragePath(strings.Join(segments[:i+1], "/"), segment) {
			p, err := t.choose(ctx, folders)
			if err != nil {
				return nil, err
			}
			if p.published() {
				at = []driveFile{p.folder}
			}
		}
	}
	return at, nil
}

// drivePoint is every folder of a point's name, and the published backup among them.
type drivePoint struct {
	folders  []driveFile
	folder   driveFile // the published one, the oldest if there are several
	decision driveDecision
	split    bool // several are published and their manifests differ
	aborted  bool // one of the folders was aborted
}

func (p drivePoint) published() bool { return p.folder.ID != "" }

func (t *driveTree) point(ctx context.Context, pointPath string) (drivePoint, error) {
	parents, err := t.folders(ctx, path.Dir(pointPath))
	if err != nil {
		return drivePoint{}, err
	}
	folders, _ := t.named(parents, path.Base(pointPath))
	return t.choose(ctx, folders)
}

func (t *driveTree) choose(ctx context.Context, folders []driveFile) (drivePoint, error) {
	p := drivePoint{folders: folders}
	for _, folder := range folders {
		d, err := t.decision(ctx, folder)
		if err != nil {
			return drivePoint{}, err
		}
		switch d.outcome {
		case driveAborted:
			p.aborted = true
		case driveCommitted:
			if !p.published() {
				p.folder, p.decision = folder, d
			}
			p.split = p.split || d.digest != p.decision.digest
		}
	}
	return p, nil
}

// driveStateFile names the one file that can decide a point folder.
func driveStateFile(folder driveFile) driveFile {
	return driveFile{ID: folder.Properties[driveStateProperty], Name: driveStateName, Parents: []string{folder.ID}}
}

func (t *driveTree) decision(ctx context.Context, folder driveFile) (driveDecision, error) {
	if d, ok := t.decided[folder.ID]; ok {
		return d, nil
	}
	d, err := t.findDecision(ctx, folder)
	if err == nil {
		t.decided[folder.ID] = d
	}
	return d, err
}

func (t *driveTree) findDecision(ctx context.Context, folder driveFile) (driveDecision, error) {
	state := driveStateFile(folder)
	if state.ID != "" {
		for _, f := range t.children[folder.ID] {
			if f.ID == state.ID {
				return driveStateDecision(f), nil
			}
		}
	}
	if _, files := t.named([]driveFile{folder}, "manifest.json"); len(files) > 0 {
		digest := files[0].SHA256
		if digest == "" {
			raw, err := t.content(ctx, files[0], protocol.BackupManifestMaxBytes)
			if err != nil {
				return driveDecision{}, err
			}
			digest = sha256Hex(raw)
		}
		return driveDecision{outcome: driveCommitted, digest: digest}, nil
	}
	if state.ID == "" {
		return driveDecision{}, nil
	}
	// It may be too new to be listed.
	f, err := t.root.Get(ctx, state)
	if errors.Is(err, os.ErrNotExist) {
		return driveDecision{}, nil
	}
	if err != nil {
		return driveDecision{}, err
	}
	t.add(f)
	return driveStateDecision(f), nil
}

func driveStateDecision(state driveFile) driveDecision {
	return driveDecision{outcome: state.Properties[driveOutcomeProperty], digest: state.Properties[driveManifestProperty], state: state}
}

// decide creates a point folder's state file. Google accepts its ID once, so the first caller on any host
// decides for all, and every caller gets the decision that stands. Removed folders and decisions are
// errors: they say nothing about who was first.
func (b gdriveBackupStorage) decide(ctx context.Context, folder driveFile, outcome, digest string) (driveDecision, error) {
	t := b.tree
	want := driveStateFile(folder)
	want.Properties = map[string]string{driveOutcomeProperty: outcome}
	if outcome == driveAborted {
		want.Properties[driveClusterProperty] = b.s.State.ClusterID
	} else {
		want.Properties[driveManifestProperty] = digest
	}
	state, err := t.root.Create(ctx, want)
	switch {
	case err == nil:
	case errors.Is(err, os.ErrNotExist):
		return driveDecision{}, errDrivePointRemoved
	case errors.Is(err, errDriveIDDeleted):
		return driveDecision{}, errDriveDecisionRemoved
	case errors.Is(err, errDriveExists):
		if state, err = t.root.Get(ctx, want); errors.Is(err, os.ErrNotExist) {
			return driveDecision{}, errDriveDecisionRemoved
		} else if err != nil {
			return driveDecision{}, err
		}
	default:
		// Google may have made it and lost the answer.
		found, getErr := t.root.Get(ctx, want)
		if getErr != nil {
			return driveDecision{}, err
		}
		state = found
	}
	t.add(state)
	d := driveStateDecision(state)
	t.decided[folder.ID] = d
	return d, nil
}

// manifest returns the file that is the manifest of a published folder. A point is whole from its commit
// on, also when a crash left the manifest under its first name.
func (t *driveTree) manifest(folder driveFile, d driveDecision) (driveFile, bool) {
	var found []driveFile
	for _, name := range []string{"manifest.json", drivePendingManifest} {
		_, files := t.named([]driveFile{folder}, name)
		found = append(found, files...)
	}
	for _, f := range found {
		if f.SHA256 == d.digest {
			return f, true
		}
	}
	if len(found) == 0 {
		return driveFile{}, false
	}
	return found[0], true
}

// finishRename gives a published folder's manifest its final name.
func (t *driveTree) finishRename(ctx context.Context, folder driveFile, d driveDecision) error {
	manifest, ok := t.manifest(folder, d)
	if _, named := t.named([]driveFile{folder}, "manifest.json"); !ok || len(named) > 0 {
		return nil
	}
	return ignoreMissing(t.root.Rename(ctx, manifest, "manifest.json"))
}

// read reads the file a path names. A folder or a Google document there is ErrBackupConflict.
func (t *driveTree) read(ctx context.Context, name string, limit int64) ([]byte, error) {
	dir, base := path.Split(name)
	dir = strings.TrimSuffix(dir, "/")
	parents, err := t.folders(ctx, dir)
	if err != nil {
		return nil, err
	}
	if base == "manifest.json" {
		for _, folder := range parents {
			if d := t.decided[folder.ID]; d.outcome == driveCommitted {
				if f, ok := t.manifest(folder, d); ok {
					if err := driveReadable(f); err != nil {
						return nil, err
					}
					raw, err := t.content(ctx, f, limit)
					if err == nil && sha256Hex(raw) != d.digest {
						return nil, backupPointDamaged("backup " + dir + " has a different manifest than the one committed")
					}
					if !errors.Is(err, os.ErrNotExist) {
						return raw, err
					}
				}
				return nil, missingDriveManifest(dir)
			}
		}
	}
	if base == protocol.BackupProtectMarkerName && protocol.ValidBackupPointPath(dir, path.Base(dir)) {
		// The mark protects the point in whichever of its folders it is.
		p, err := t.point(ctx, dir)
		if err != nil {
			return nil, err
		}
		parents = p.folders
	}
	folders, files := t.named(parents, base)
	for _, f := range files {
		if err := driveReadable(f); err != nil {
			return nil, err
		}
		raw, err := t.content(ctx, f, limit)
		// Another host can have replaced a marker while this host still lists the old ID.
		if base != protocol.BackupProtectMarkerName || !errors.Is(err, os.ErrNotExist) {
			return raw, err
		}
	}
	if len(folders) > 0 {
		return nil, fmt.Errorf("%w: %s is a folder", ErrBackupConflict, name)
	}
	return nil, os.ErrNotExist
}

// driveGoogleDocument reports a file only Google can open: a document, a shortcut.
func driveGoogleDocument(f driveFile) bool {
	return f.MimeType != driveFolderType && strings.HasPrefix(f.MimeType, "application/vnd.google-apps.")
}

func driveReadable(f driveFile) error {
	if driveGoogleDocument(f) {
		return fmt.Errorf("%w: %s is a Google document", ErrBackupConflict, f.Name)
	}
	return nil
}

// artifact finds a file the manifest names, by its size and checksum when there are several.
func (t *driveTree) artifact(folder driveFile, artifact protocol.BackupDiskArtifact) (driveFile, bool) {
	dir, name := path.Split(artifact.Filename)
	parents := []driveFile{folder}
	if dir != "" {
		parents, _ = t.named(parents, strings.TrimSuffix(dir, "/"))
	}
	_, files := t.named(parents, name)
	for _, f := range files {
		if f.Size == artifact.Size && (f.SHA256 == "" || f.SHA256 == artifact.SHA256) && !driveGoogleDocument(f) {
			return f, true
		}
	}
	return driveFile{}, false
}

// content returns a small file's bytes, from memory when this process has read the same ones before.
func (t *driveTree) content(ctx context.Context, f driveFile, limit int64) ([]byte, error) {
	if f.Size > limit {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", ErrBackupConflict, f.Name, limit)
	}
	key := driveContentKey{t.root.c.credential.reference, t.root.id, f.ID}
	if raw, ok := driveContents.load(key, f.SHA256); ok {
		return raw, nil
	}
	r := t.reader(ctx, f)
	defer r.Close()
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit || f.SHA256 != "" && sha256Hex(raw) != f.SHA256 {
		return nil, fmt.Errorf("%w: %s changed while it was read", ErrBackupConflict, f.Name)
	}
	if f.SHA256 != "" {
		driveContents.store(key, f.SHA256, raw)
	}
	return raw, nil
}

func (t *driveTree) reader(ctx context.Context, f driveFile) io.ReadCloser {
	if f.Size <= driveDownloadPart {
		return t.root.reader(ctx, f, 0, f.Size)
	}
	ctx, cancel := context.WithCancel(ctx)
	return &driveParallelReader{ctx: ctx, cancel: cancel, root: t.root, file: f}
}

// driveParallelReader reads a large file in parts, several at once, and returns them in order.
type driveParallelReader struct {
	ctx    context.Context
	cancel context.CancelFunc
	root   *driveRoot
	file   driveFile
	next   int64            // where the next part to request starts
	parts  []chan drivePart // requested, in file order
	buffer []byte           // of the part being returned; the next request reuses it
	unread []byte
	err    error // after unread
}

type drivePart struct {
	buffer []byte
	n      int
	err    error
}

func (r *driveParallelReader) Read(p []byte) (int, error) {
	for len(r.unread) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		for len(r.parts) < driveDownloads && r.next < r.file.Size {
			r.request()
		}
		if len(r.parts) == 0 {
			return 0, io.EOF
		}
		part := <-r.parts[0]
		r.parts = r.parts[1:]
		r.buffer, r.unread, r.err = part.buffer, part.buffer[:part.n], part.err
	}
	n := copy(p, r.unread)
	r.unread = r.unread[n:]
	return n, nil
}

func (r *driveParallelReader) request() {
	start, end := r.next, min(r.next+driveDownloadPart, r.file.Size)
	buffer := r.buffer
	r.next, r.buffer = end, nil
	if buffer == nil {
		buffer = make([]byte, driveDownloadPart)
	}
	done := make(chan drivePart, 1)
	r.parts = append(r.parts, done)
	go func() {
		body := r.root.reader(r.ctx, r.file, start, end)
		defer body.Close()
		n, err := io.ReadFull(body, buffer[:end-start])
		if err == io.ErrUnexpectedEOF {
			err = io.EOF // the file is shorter than listed, and ends here
		}
		done <- drivePart{buffer, n, err}
	}()
}

// Close stops the requests still running and waits for them.
func (r *driveParallelReader) Close() error {
	r.cancel()
	for _, part := range r.parts {
		<-part
	}
	r.parts, r.unread, r.err = nil, nil, os.ErrClosed
	return nil
}

func (r *driveRoot) reader(ctx context.Context, f driveFile, offset, end int64) *driveReader {
	return &driveReader{ctx: ctx, root: r, file: f, offset: offset, end: end, patience: r.c.patience()}
}

// driveReader reads a file from offset to end and goes on from where a connection broke.
type driveReader struct {
	ctx      context.Context
	root     *driveRoot
	file     driveFile
	offset   int64
	end      int64
	body     io.ReadCloser
	broken   bool
	patience *drivePatience
}

func (r *driveReader) Read(p []byte) (int, error) {
	for {
		if r.broken {
			if err := r.patience.next(r.ctx, errDriveUnreachable); err != nil {
				return 0, err
			}
			r.broken = false
		}
		if r.body == nil {
			body, err := r.root.Download(r.ctx, r.file, r.offset, r.end)
			if err != nil {
				return 0, err
			}
			r.body = body
		}
		n, err := r.body.Read(p)
		if n > 0 {
			r.offset += int64(n)
			r.patience.progress()
		}
		if errors.Is(err, errDriveUnreachable) {
			_ = r.body.Close()
			r.body, r.broken, err = nil, true, nil
			if n == 0 {
				continue
			}
		}
		return n, err
	}
}

func (r *driveReader) Close() error {
	if r.body == nil {
		return nil
	}
	return r.body.Close()
}
