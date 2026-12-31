// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const discoveryLimit = 64

var (
	discoveryMounts    = func() (*os.File, error) { return os.Open("/proc/mounts") }
	discoveryNFSLine   = regexp.MustCompile(`^d[-rwxstST]{9}\s+\d+\s+\d+\s+\d+\s+\d+\s+(.+)$`)
	discoverySMBLine   = regexp.MustCompile(`^\s*(.+?)\s+([A-Z]+)\s+\d+\s+`)
	discoveryLocalSafe = localStorage
)

// DiscoverStorage performs transient observations only: it never mounts, creates kernel sessions or persists data.
// journalDir holds the host's registrations, whose folders and datasets are not offered again.
func DiscoverStorage(ctx context.Context, journalDir string, r protocol.StorageDiscoveryRequest) protocol.StorageDiscoveryResult {
	result := protocol.StorageDiscoveryResult{RequestID: r.RequestID, ClusterID: r.ClusterID, HostID: r.HostID, Status: "failed", ObservedAt: time.Now().UTC()}
	if err := protocol.ValidateStorageDiscovery(r); err != nil {
		result.Error = err.Error()
		return result
	}
	if ctx.Err() != nil {
		result.Status = "cancelled"
		result.Error = "discovery cancelled"
		return result
	}
	var candidates []protocol.StorageDiscoveryCandidate
	var err error
	switch r.Kind {
	case protocol.StorageKindLocal:
		var used usedStorage
		if used, err = readUsedStorage(journalDir); err == nil {
			candidates, err = discoverDirectories(ctx, r.Path, used)
		}
		if err == nil && r.Import {
			candidates, err = discoverImportable(ctx, candidates, discoverLocalFilesystems)
		}
	case protocol.StorageKindZFS:
		var used usedStorage
		if used, err = readUsedStorage(journalDir); err == nil {
			candidates, err = discoverMounted(ctx, "zfs", r.Path, "")
			candidates = used.newDatasets(candidates)
		}
		if err == nil && r.Import {
			candidates, err = discoverImportable(ctx, candidates, discoverZFSPools)
		}
	case protocol.StorageKindNFS:
		candidates, err = discoverNFS(ctx, r)
	case protocol.StorageKindSMB:
		candidates, err = discoverSMB(ctx, r)
	case protocol.StorageKindISCSI:
		if r.TargetIQN != "" {
			result.ISCSILUNs, err = inspectISCSILUNs(ctx, r)
		} else {
			candidates, err = discoverISCSI(ctx, r)
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		result.ISCSILUNs = nil
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			result.Status = "cancelled"
			result.Error = "discovery cancelled"
		} else {
			result.Error = "storage discovery is unavailable"
		}
		return result
	}
	result.Status = "succeeded"
	result.Candidates = candidates
	return result
}

// usedStorage is what the repositories registered on this host already use, and where the host has
// filesystems mounted.
type usedStorage struct {
	roots, mounts []string
	datasets      map[string]bool
}

func readUsedStorage(journalDir string) (usedStorage, error) {
	used := usedStorage{datasets: map[string]bool{}}
	registered, checks := NewManaged(journalDir).AppliedStorage()
	if i := slices.IndexFunc(checks, func(check protocol.Check) bool { return check.Status == "failed" }); i >= 0 {
		log.Printf("storage discovery cannot read this host's repositories: %s", checks[i].Error)
		return used, ErrManagedJournalIncomplete
	}
	for _, s := range registered {
		if s.Tombstone {
			continue
		}
		if s.Path != "" {
			used.roots = append(used.roots, s.Path)
		}
		if s.Source.ZFS != nil {
			used.datasets[discoveryDataset(s.Source.ZFS)] = true
			if s.Source.ZFS.MountPath != "" {
				used.roots = append(used.roots, s.Source.ZFS.MountPath)
			}
		}
	}
	var err error
	used.mounts, err = discoveryMountPoints()
	return used, err
}

func discoveryWithin(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+"/")
}

// folder reports whether a repository uses path. A filesystem mounted inside a repository is
// separate storage.
func (u usedStorage) folder(path string) bool {
	return slices.ContainsFunc(u.roots, func(root string) bool {
		return discoveryWithin(path, root) && !slices.ContainsFunc(u.mounts, func(mount string) bool {
			return mount != root && discoveryWithin(mount, root) && discoveryWithin(path, mount)
		})
	})
}

// newDatasets keeps the datasets no repository uses, each once however often it is mounted,
// preferring a mount that is not Core's own.
func (u usedStorage) newDatasets(found []protocol.StorageDiscoveryCandidate) []protocol.StorageDiscoveryCandidate {
	var out []protocol.StorageDiscoveryCandidate
	listed := map[string]int{}
	for _, c := range found {
		dataset := discoveryDataset(c.Source.ZFS)
		if i, ok := listed[dataset]; ok {
			if discoveryWithin(out[i].Path, storageMountRoot) {
				out[i] = c
			}
		} else if !u.datasets[dataset] && len(out) < discoveryLimit {
			listed[dataset] = len(out)
			out = append(out, c)
		}
	}
	return out
}

func discoveryDataset(z *protocol.ZFSStorageSource) string {
	if z.Dataset == z.Pool || strings.HasPrefix(z.Dataset, z.Pool+"/") {
		return z.Dataset
	}
	return z.Pool + "/" + z.Dataset
}

func discoveryMountPoints() ([]string, error) {
	f, err := discoveryMounts()
	if err != nil {
		return nil, errors.New("mounted storage cannot be inspected")
	}
	defer f.Close()
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	var out []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		if v := strings.Fields(s.Text()); len(v) > 1 {
			out = append(out, unescape.Replace(v[1]))
		}
	}
	return out, s.Err()
}

func discoverDirectories(ctx context.Context, root string, used usedStorage) ([]protocol.StorageDiscoveryCandidate, error) {
	if root == "" {
		root = "/var/lib/libvirt/images"
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, errors.New("unsafe directory")
	}
	i, err := os.Lstat(root)
	if err != nil || i.Mode()&os.ModeSymlink != 0 || !i.IsDir() {
		return nil, errors.New("directory is unavailable")
	}
	if err := discoveryLocalSafe(root); err != nil {
		return nil, errors.New("directory is not a Core-safe storage path")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, errors.New("directory cannot be listed")
	}
	var out []protocol.StorageDiscoveryCandidate
	if !used.folder(root) {
		out = append(out, protocol.StorageDiscoveryCandidate{Kind: protocol.StorageKindLocal, Path: root, Browsable: true})
	}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(out) == discoveryLimit {
			break
		}
		p := filepath.Join(root, e.Name())
		if used.folder(p) {
			continue
		}
		i, err := os.Lstat(p)
		if err == nil && i.IsDir() && i.Mode()&os.ModeSymlink == 0 && discoveryLocalSafe(p) == nil {
			out = append(out, protocol.StorageDiscoveryCandidate{Kind: protocol.StorageKindLocal, Path: p, Browsable: true})
		}
	}
	return out, nil
}

func discoverNFS(ctx context.Context, r protocol.StorageDiscoveryRequest) ([]protocol.StorageDiscoveryCandidate, error) {
	if r.Path != "" {
		// libnfs-utils lists an explicitly selected export without creating a kernel mount.
		uid, gid, err := libvirtQEMUIdentity(ctx)
		if err != nil {
			return nil, err
		}
		u := url.URL{Scheme: "nfs", Host: r.Server, Path: r.Path, RawQuery: "uid=" + url.QueryEscape(uid) + "&gid=" + url.QueryEscape(gid)}
		b, err := nativeRun(ctx, "nfs-ls", u.String())
		if err != nil {
			return nil, err
		}
		var out []protocol.StorageDiscoveryCandidate
		for _, line := range strings.Split(string(b), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			directory, ok := discoveryNFSDirectory(line)
			if !ok {
				continue
			}
			out = append(out, protocol.StorageDiscoveryCandidate{Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: r.Server, Export: r.Path, Directory: directory}}, Path: r.Path + "/" + directory, Browsable: true})
			if len(out) == discoveryLimit {
				break
			}
		}
		return out, nil
	}
	b, err := nativeRun(ctx, "showmount", "-e", r.Server)
	if err != nil {
		return nil, err
	}
	var out []protocol.StorageDiscoveryCandidate
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := strings.Fields(line)
		if len(f) == 0 || !strings.HasPrefix(f[0], "/") || (r.Path != "" && f[0] != r.Path) {
			continue
		}
		out = append(out, protocol.StorageDiscoveryCandidate{Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: r.Server, Export: f[0]}}, Path: f[0], Browsable: true})
		if len(out) == discoveryLimit {
			break
		}
	}
	return out, nil
}

func discoverSMB(ctx context.Context, r protocol.StorageDiscoveryRequest) ([]protocol.StorageDiscoveryCandidate, error) {
	// The password file lives on RAM-backed tmpfs, so it never reaches a disk.
	f, err := os.CreateTemp("/dev/shm", "nex-smb-discovery-")
	if err != nil {
		return nil, err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return nil, err
	}
	text := "password=\n"
	if r.Credentials != nil {
		body, err := smbAuthFileBody(r.Credentials.Username, r.Credentials.Secret, r.Credentials.Domain)
		if err != nil {
			return nil, err
		}
		text = body
	}
	if _, err = f.WriteString(text); err != nil {
		f.Close()
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	args := []string{"-g", "-A", name}
	if r.Path == "" {
		args = append(args, "-L", r.Server)
		b, err := nativeRun(ctx, "smbclient", args...)
		if err != nil {
			return nil, err
		}
		return markExistingSMBCandidates(ctx, name, parseSMBShares(ctx, r.Server, string(b))), nil
	}
	share, dir, ok := discoverySMBPath(r.Path)
	if !ok {
		return nil, errors.New("unsafe SMB path")
	}
	args = append(args, "//"+r.Server+"/"+share, "-D", dir, "-c", "ls")
	b, err := nativeRun(ctx, "smbclient", args...)
	if err != nil {
		return nil, err
	}
	return markExistingSMBCandidates(ctx, name, parseSMBDirectories(ctx, r.Server, share, dir, string(b))), nil
}
func discoverySMBPath(v string) (string, string, bool) {
	p := strings.Split(strings.TrimPrefix(path.Clean(v), "/"), "/")
	if len(p) == 0 {
		return "", "", false
	}
	for i, x := range p {
		if !discoveryComponent(x) || (i == 0 && !protocol.ValidSMBShare(x)) {
			return "", "", false
		}
	}
	return p[0], strings.Join(p[1:], "/"), true
}
func parseSMBShares(ctx context.Context, server, text string) []protocol.StorageDiscoveryCandidate {
	var out []protocol.StorageDiscoveryCandidate
	for _, line := range strings.Split(text, "\n") {
		if ctx.Err() != nil || len(out) == discoveryLimit {
			break
		}
		p := strings.Split(line, "|")
		if len(p) < 2 || p[0] != "Disk" || !protocol.ValidSMBShare(p[1]) {
			continue
		}
		out = append(out, protocol.StorageDiscoveryCandidate{Kind: protocol.StorageKindSMB, Source: protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: server, Share: p[1]}}, Path: "/" + p[1], Browsable: true})
	}
	return out
}
func parseSMBDirectories(ctx context.Context, server, share, dir, text string) []protocol.StorageDiscoveryCandidate {
	var out []protocol.StorageDiscoveryCandidate
	for _, line := range strings.Split(text, "\n") {
		if ctx.Err() != nil || len(out) == discoveryLimit {
			break
		}
		p := discoverySMBLine.FindStringSubmatch(line)
		if len(p) != 3 || !strings.Contains(p[2], "D") || !discoveryComponent(p[1]) {
			continue
		}
		out = append(out, protocol.StorageDiscoveryCandidate{Kind: protocol.StorageKindSMB, Source: protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: server, Share: share}}, Path: "/" + share + "/" + strings.TrimPrefix(dir+"/"+p[1], "/"), Browsable: true})
	}
	return out
}

func markExistingSMBCandidates(ctx context.Context, credFile string, candidates []protocol.StorageDiscoveryCandidate) []protocol.StorageDiscoveryCandidate {
	for i := range candidates {
		if err := ctx.Err(); err != nil {
			break
		}
		if candidates[i].Source.SMB == nil {
			continue
		}
		share, dir, ok := discoverySMBPath(candidates[i].Path)
		if !ok {
			continue
		}
		candidates[i].Existing = smbMarkerPresent(ctx, credFile, candidates[i].Source.SMB.Server, share, dir)
	}
	return candidates
}

func smbMarkerPresent(ctx context.Context, credFile, server, share, dir string) bool {
	args := []string{"-g", "-A", credFile, "//" + server + "/" + share}
	if dir != "" {
		args = append(args, "-D", dir)
	}
	args = append(args, "-c", "ls "+smbMarkerName)
	b, err := nativeRun(ctx, "smbclient", args...)
	return err == nil && smbListingHasMarker(string(b))
}

func smbListingHasMarker(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		p := discoverySMBLine.FindStringSubmatch(line)
		if len(p) == 3 && p[1] == smbMarkerName && !strings.Contains(p[2], "D") {
			return true
		}
	}
	return false
}

func discoveryNFSDirectory(line string) (string, bool) {
	if p := discoveryNFSLine.FindStringSubmatch(line); len(p) == 2 && discoveryComponent(p[1]) {
		return p[1], true
	}
	p := strings.Fields(line)
	if len(p) == 2 && strings.HasPrefix(p[0], "d") && discoveryComponent(p[1]) {
		return p[1], true
	}
	return "", false
}

func discoveryComponent(v string) bool {
	return v != "" && v != "." && v != ".." && len(v) <= 253 && !strings.ContainsAny(v, "/\\\x00\r\n") && !strings.ContainsFunc(v, unicode.IsControl)
}

func discoverISCSI(ctx context.Context, r protocol.StorageDiscoveryRequest) ([]protocol.StorageDiscoveryCandidate, error) {
	// nonpersistent SendTargets writes no discovery database, node or session; no login is issued.
	b, err := nativeRun(ctx, "iscsiadm", "-m", "discoverydb", "-t", "sendtargets", "-p", r.Server, "-o", "nonpersistent", "--discover")
	if iscsiNoActiveSessionsError(err) {
		return nil, nil // open-iscsi's typed "no objects found" exit, not a transport failure
	}
	if err != nil {
		return nil, err
	}
	// SendTargets prints one `host:port,tpgt target` line per portal of each target.
	var out []protocol.StorageDiscoveryCandidate
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p := strings.Fields(line)
		if len(p) < 2 || !protocol.ValidISCSITarget(p[1]) {
			continue
		}
		i := slices.IndexFunc(out, func(c protocol.StorageDiscoveryCandidate) bool { return c.Source.ISCSI.TargetIQN == p[1] })
		if i < 0 {
			if len(out) == discoveryLimit {
				continue
			}
			out = append(out, protocol.StorageDiscoveryCandidate{Kind: protocol.StorageKindISCSI, Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: r.Server, TargetIQN: p[1]}}})
			i = len(out) - 1
		}
		portal, err := canonicalSessionPortal(p[0])
		if err == nil && !slices.Contains(out[i].AdvertisedPortals, portal) {
			out[i].AdvertisedPortals = append(out[i].AdvertisedPortals, portal)
		}
	}
	return out, nil
}

func discoverMounted(ctx context.Context, fstype, root, server string) ([]protocol.StorageDiscoveryCandidate, error) {
	f, err := discoveryMounts()
	if err != nil {
		return nil, errors.New("mounted storage cannot be inspected")
	}
	defer f.Close()
	var out []protocol.StorageDiscoveryCandidate
	s := bufio.NewScanner(f)
	for s.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		v := strings.Fields(s.Text())
		if len(v) < 3 || (fstype != "" && v[2] != fstype && !(fstype == "nfs" && v[2] == "nfs4")) {
			continue
		}
		source, mount := v[0], v[1]
		if root != "" && mount != root {
			continue
		}
		if server != "" && !strings.HasPrefix(source, server+":") && !strings.HasPrefix(source, "//"+server+"/") {
			continue
		}
		c := protocol.StorageDiscoveryCandidate{Path: mount, Browsable: true}
		switch v[2] {
		case "nfs", "nfs4":
			p := strings.SplitN(source, ":", 2)
			if len(p) != 2 {
				continue
			}
			c.Kind = protocol.StorageKindNFS
			c.Source.NFS = &protocol.NFSStorageSource{Server: p[0], Export: p[1]}
		case "cifs":
			p := strings.Split(strings.TrimPrefix(source, "//"), "/")
			if len(p) != 2 {
				continue
			}
			c.Kind = protocol.StorageKindSMB
			c.Source.SMB = &protocol.SMBStorageSource{Server: p[0], Share: p[1]}
		case "zfs":
			p := strings.SplitN(source, "/", 2)
			if len(p) != 2 {
				continue
			}
			c.Kind = protocol.StorageKindZFS
			c.Source.ZFS = &protocol.ZFSStorageSource{Pool: p[0], Dataset: source, MountPath: mount}
		default:
			continue
		}
		out = append(out, c)
	}
	if s.Err() != nil {
		return nil, errors.New("mounted storage cannot be inspected")
	}
	return out, nil
}

// discoverImportable is an import scan's answer: the mounted candidates, each saying whether its
// .nex-recovery directory holds a recovery record, then what unmounted the host's disks hold.
func discoverImportable(ctx context.Context, mounted []protocol.StorageDiscoveryCandidate, unmounted func(context.Context) ([]protocol.StorageDiscoveryCandidate, error)) ([]protocol.StorageDiscoveryCandidate, error) {
	for i := range mounted {
		mounted[i].RecoveryRecord = holdsFileRecoveryRecord(mounted[i].Path)
	}
	found, err := unmounted(ctx)
	return append(mounted, found...), err
}

func holdsFileRecoveryRecord(root string) bool {
	for slot := range fileRecoverySlotCount {
		if info, err := os.Lstat(fileRecoverySlotPath(filepath.Join(root, FileRecoveryDirectory), slot)); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

type localDiscoveryBlock struct {
	Path        string                `json:"path"`
	FSType      string                `json:"fstype"`
	UUID        string                `json:"uuid"`
	Label       string                `json:"label"`
	Size        uint64                `json:"size"`
	Transport   string                `json:"tran"`
	Mountpoints []string              `json:"mountpoints"`
	Children    []localDiscoveryBlock `json:"children"`
}

var localFilesystemUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// discoverLocalFilesystems lists the filesystems localFilesystems finds that an import can mount.
func discoverLocalFilesystems(ctx context.Context) ([]protocol.StorageDiscoveryCandidate, error) {
	found, err := localFilesystems(ctx, func(string, string) bool { return false })
	if err != nil {
		return nil, err
	}
	var out []protocol.StorageDiscoveryCandidate
	for _, f := range found {
		if f.refusal == "" && len(out) < discoveryLimit {
			out = append(out, protocol.StorageDiscoveryCandidate{Kind: protocol.StorageKindLocal, Filesystem: &f.LocalFilesystem})
		}
	}
	return out, nil
}

// localFilesystem is a UUID this host's disks carry. refusal says why Core must not mount it; it
// is empty for one an import can mount.
type localFilesystem struct {
	protocol.LocalFilesystem
	device  string
	refusal string
}

// localFilesystems lists every UUID on disks, partitions, md arrays and LVM volumes. Core mounts
// only an ext4, XFS or Btrfs filesystem, never one on a disk holding anything mounted or swap (the
// system disk among them) nor on a SAN disk, and never one a mount by UUID could mistake for
// another. A mount leftover reports as Core's own does not count as use. It reads only what
// lsblk reports.
func localFilesystems(ctx context.Context, leftover func(uuid, mount string) bool) ([]localFilesystem, error) {
	raw, err := nativeRun(ctx, "lsblk", "--json", "--tree", "--bytes", "--output", "PATH,FSTYPE,UUID,LABEL,SIZE,TRAN,MOUNTPOINTS")
	if err != nil {
		return nil, err
	}
	var list struct {
		BlockDevices []localDiscoveryBlock `json:"blockdevices"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, errors.New("invalid lsblk output")
	}
	var out []localFilesystem
	var walk func(b localDiscoveryBlock, refusal string)
	walk = func(b localDiscoveryBlock, refusal string) {
		if localFilesystemUUID.MatchString(b.UUID) {
			i := slices.IndexFunc(out, func(f localFilesystem) bool { return f.UUID == b.UUID })
			switch {
			case i < 0:
				if refusal == "" && b.FSType != "ext4" && b.FSType != "xfs" && b.FSType != "btrfs" {
					refusal = "Core imports only ext4, XFS and Btrfs filesystems"
				}
				label := b.Label
				if strings.ContainsFunc(label, func(r rune) bool { return r < ' ' || r > '~' }) || len(label) > 255 {
					label = ""
				}
				out = append(out, localFilesystem{LocalFilesystem: protocol.LocalFilesystem{UUID: b.UUID, Type: b.FSType, Label: label, SizeBytes: b.Size}, device: b.Path, refusal: refusal})
			case out[i].device != b.Path && (b.FSType != "btrfs" || out[i].Type != "btrfs"):
				// A mount by UUID could not tell a cloned filesystem from the original, wherever
				// either lies. The devices of one Btrfs filesystem share its UUID.
				out[i].refusal = "more than one device carries that UUID; detach the copy, then import again"
			case out[i].refusal == "":
				// An md array or a volume appears under each disk it spans.
				out[i].refusal = refusal
			}
		}
		for _, child := range b.Children {
			walk(child, refusal)
		}
	}
	for _, disk := range list.BlockDevices {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		refusal := ""
		if transport := strings.ToLower(disk.Transport); transport == "iscsi" || transport == "fc" || transport == "fcoe" {
			refusal = "it is on a SAN disk; Core imports only from this host's own disks"
		} else if localBlockInUse(disk, leftover) {
			refusal = "its disk is in use; Core imports only from a disk with nothing mounted"
		}
		walk(disk, refusal)
	}
	return out, nil
}

func localBlockInUse(b localDiscoveryBlock, leftover func(uuid, mount string) bool) bool {
	return slices.ContainsFunc(b.Mountpoints, func(v string) bool { return v != "" && !leftover(b.UUID, v) }) ||
		slices.ContainsFunc(b.Children, func(c localDiscoveryBlock) bool { return localBlockInUse(c, leftover) })
}

// discoverZFSPools lists the pools zpool import finds on this host's disks that are not imported,
// importing none. For a pool another system imported last it names that system, read from the
// pool's configuration with zdb.
func discoverZFSPools(ctx context.Context) ([]protocol.StorageDiscoveryCandidate, error) {
	raw, err := nativeRun(ctx, "zpool", "import")
	if err != nil {
		if strings.Contains(err.Error(), "no pools available") {
			return nil, nil
		}
		return nil, err
	}
	var out []protocol.StorageDiscoveryCandidate
	for _, pool := range parseZFSImportablePools(string(raw)) {
		if len(out) == discoveryLimit {
			break
		}
		if pool.Foreign {
			pool.LastHostname, pool.SameMachine = zfsPoolLastSystem(ctx, pool.Name)
		}
		if id, ok := strings.CutPrefix(pool.Name, "nex-"); ok && storageID.MatchString(id) {
			pool.NexRepositoryID = id
		}
		out = append(out, protocol.StorageDiscoveryCandidate{Kind: protocol.StorageKindZFS, Source: protocol.StorageSource{ZFS: &protocol.ZFSStorageSource{Pool: pool.Name}}, ZFSPool: &pool})
	}
	return out, nil
}

var (
	zfsImportField = regexp.MustCompile(`^\s*(pool|id|state|status|action|see|config|comment|errata):\s*(.*)$`)
	zfsImportGUID  = regexp.MustCompile(`^[0-9]{1,20}$`)
	zfsImportState = regexp.MustCompile(`^[A-Z_]{1,32}$`)
	zdbHostname    = regexp.MustCompile(`^\s*hostname: '([!-~][ -~]{0,254})'$`)
)

// parseZFSImportablePools reads zpool import's listing: a pool, id and state line for each pool,
// and a status that says when another system imported the pool last. Its device tree, after
// config:, is not read.
func parseZFSImportablePools(text string) []protocol.ZFSImportablePool {
	var out []protocol.ZFSImportablePool
	var pool *protocol.ZFSImportablePool
	key, status := "", ""
	finish := func() {
		if pool != nil && nativeZFSName.MatchString(pool.Name) && !strings.Contains(pool.Name, "/") && zfsImportGUID.MatchString(pool.GUID) && zfsImportState.MatchString(pool.State) {
			pool.Foreign = strings.Contains(strings.Join(strings.Fields(status), " "), "by another system")
			out = append(out, *pool)
		}
	}
	for _, line := range strings.Split(text, "\n") {
		m := zfsImportField.FindStringSubmatch(line)
		switch {
		case m != nil && m[1] == "pool":
			finish()
			pool, key, status = &protocol.ZFSImportablePool{Name: m[2]}, "pool", ""
		case pool == nil || key == "config":
		case m != nil:
			key = m[1]
			switch key {
			case "id":
				pool.GUID = m[2]
			case "state":
				pool.State = m[2]
			case "status":
				status = m[2]
			}
		case key == "status":
			status += " " + line
		}
	}
	finish()
	return out
}
