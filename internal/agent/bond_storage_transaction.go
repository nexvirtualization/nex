// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

var bondStorageRun = func(ctx context.Context, name string, args ...string) ([]byte, error) {
	var output bondStorageOutput
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

type bondStorageOutput struct{ bytes.Buffer }

func (output *bondStorageOutput) Write(p []byte) (int, error) {
	if len(p) > (1<<20)-output.Len() {
		return 0, errors.New("native storage observation exceeds limit")
	}
	return output.Buffer.Write(p)
}

var bondStorageLookup = net.DefaultResolver.LookupNetIP
var bondStorageNetDir = "/sys/class/net"
var bondStorageProcDir = "/proc"
var bondStorageMountInfo = func() ([]byte, error) { return os.ReadFile("/proc/self/mountinfo") }
var bondStorageSameMountNS = func(dir string) (bool, error) {
	ours, err := os.Stat("/proc/self/ns/mnt")
	if err != nil {
		return false, err
	}
	other, err := os.Stat(filepath.Join(dir, "ns", "mnt"))
	if err != nil {
		return false, err
	}
	return os.SameFile(ours, other), nil
}
var bondStorageInterfaceName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
var bondStorageSanlockList = func(ctx context.Context) ([]byte, error) {
	var output bondStorageOutput
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-c", `import json,sanlock,sys
try:
  spaces=sanlock.get_lockspaces()
  if not isinstance(spaces,list): sys.exit(2)
  out=[]
  for space in spaces:
    path=space.get("path")
    flags=space.get("flags")
    host=space.get("host_id")
    if not isinstance(path,str) or type(flags) is not int or type(host) is not int: sys.exit(3)
    out.append({"path":path,"flags":flags,"host_id":host})
  sys.stdout.write(json.dumps(out,separators=(",",":")))
except Exception:
  sys.exit(4)`)
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

// bondStorageNoLockspaces proves an unleased file repository has no local
// sanlock lockspace before treating its network path as independently idle.
func bondStorageNoLockspaces(ctx context.Context, roots []string) error {
	return bondStorageNoUnknownLockspaces(ctx, roots, nil)
}

func bondStorageNoUnknownLockspaces(ctx context.Context, roots []string, allowed map[string]bool) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var canonical []string
	for _, root := range roots {
		path, err := filepath.EvalSymlinks(root)
		if err != nil || !filepath.IsAbs(path) {
			return errors.New("unleased storage path is unavailable")
		}
		canonical = append(canonical, path)
	}
	aliases, err := bondStorageMountAliases(canonical)
	if err != nil {
		return err
	}
	data, err := bondStorageSanlockList(ctx)
	if err != nil || len(data) > 1<<20 {
		return errors.New("sanlock lockspace inventory is unavailable")
	}
	var spaces []struct {
		Path   string `json:"path"`
		Flags  int    `json:"flags"`
		HostID uint64 `json:"host_id"`
	}
	if json.Unmarshal(data, &spaces) != nil || spaces == nil || len(spaces) > 10000 {
		return errors.New("sanlock lockspace inventory is invalid")
	}
	for _, space := range spaces {
		if !filepath.IsAbs(space.Path) || filepath.Clean(space.Path) != space.Path || space.HostID == 0 || space.Flags < 0 {
			return errors.New("sanlock lockspace identity is invalid")
		}
		real, err := filepath.EvalSymlinks(space.Path)
		if err != nil {
			return errors.New("sanlock lockspace path is unavailable")
		}
		for _, root := range aliases {
			for _, path := range []string{space.Path, real} {
				if (path == root || strings.HasPrefix(path, root+string(filepath.Separator))) && !allowed[space.Path] && !allowed[real] {
					return errors.New("unleased storage still has a local sanlock lockspace")
				}
			}
		}
	}
	return nil
}

// checkBondStorageOpenFiles refuses open files and mapped files on affected
// mounts, except exact lease files held by the native sanlock daemon.
func checkBondStorageOpenFiles(ctx context.Context, roots []string, leaseFiles map[string]bool) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var canonicalRoots []string
	rootDevices := map[string]bool{}
	for _, root := range roots {
		if !filepath.IsAbs(root) || filepath.Clean(root) != root {
			return errors.New("storage root is invalid")
		}
		resolved, err := filepath.EvalSymlinks(root)
		if err != nil {
			return errors.New("storage root cannot be inspected")
		}
		device, err := bondStorageFilesystemDevice(resolved)
		if err != nil {
			return errors.New("storage filesystem identity is unavailable")
		}
		rootDevices[device] = true
		canonicalRoots = append(canonicalRoots, resolved)
	}
	if len(canonicalRoots) == 0 {
		return nil
	}
	canonicalRoots, err := bondStorageMountAliases(canonicalRoots)
	if err != nil {
		return err
	}
	processes, err := os.ReadDir(bondStorageProcDir)
	if err != nil || len(processes) > 32768 {
		return errors.New("process inventory is unavailable")
	}
	count := 0
	for _, process := range processes {
		if _, err := strconv.ParseUint(process.Name(), 10, 32); err != nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		dir := filepath.Join(bondStorageProcDir, process.Name())
		namespaceChecked := false
		processRoots := canonicalRoots
		processLeases := leaseFiles
		check := func(path, descriptor, mappedDevice string) error {
			path = strings.TrimSuffix(path, " (deleted)")
			if !filepath.IsAbs(path) {
				return nil
			}
			if !namespaceChecked {
				same, err := bondStorageSameMountNS(dir)
				if err != nil {
					return errors.New("process mount namespace is unavailable")
				}
				if !same {
					data, err := os.ReadFile(filepath.Join(dir, "mountinfo"))
					if err != nil {
						return errors.New("process mount topology is unavailable")
					}
					processRoots, err = bondStorageMountAliasesIn(canonicalRoots, data)
					if err != nil {
						return err
					}
					processLeases = map[string]bool{}
					for lease := range leaseFiles {
						aliases, err := bondStorageMountAliasesIn([]string{lease}, data)
						if err != nil {
							return err
						}
						for _, alias := range aliases {
							processLeases[alias] = true
						}
					}
				}
				namespaceChecked = true
			}
			matched := false
			for _, root := range processRoots {
				if path == root || strings.HasPrefix(path, root+string(filepath.Separator)) {
					matched = true
					break
				}
			}
			if !matched {
				if descriptor != "" {
					device, err := bondStorageFilesystemDevice(descriptor)
					if os.IsNotExist(err) {
						return nil
					}
					if err != nil {
						return errors.New("process descriptor filesystem is unavailable")
					}
					matched = rootDevices[device]
				} else {
					major, minor, ok := strings.Cut(mappedDevice, ":")
					majorID, majorErr := strconv.ParseUint(major, 16, 32)
					minorID, minorErr := strconv.ParseUint(minor, 16, 32)
					if !ok || majorErr != nil || minorErr != nil {
						return errors.New("process mapped filesystem is invalid")
					}
					matched = rootDevices[fmt.Sprintf("%x:%x", majorID, minorID)]
				}
			}
			if !matched {
				return nil
			}
			if processLeases[path] {
				exe, err := os.Readlink(filepath.Join(dir, "exe"))
				if err == nil && exe == "/usr/sbin/sanlock" {
					return nil
				}
			}
			return errors.New("affected storage has an open native user")
		}
		entries, err := os.ReadDir(filepath.Join(dir, "fd"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return errors.New("process file descriptors are unavailable")
		}
		count += len(entries)
		if count > 1000000 {
			return errors.New("process file descriptor limit exceeded")
		}
		for _, fd := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			target, err := os.Readlink(filepath.Join(dir, "fd", fd.Name()))
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return errors.New("process file descriptor is unavailable")
			}
			if err := check(target, filepath.Join(dir, "fd", fd.Name()), ""); err != nil {
				return err
			}
		}
		maps, err := os.Open(filepath.Join(dir, "maps"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return errors.New("process memory maps are unavailable")
		}
		data, err := io.ReadAll(io.LimitReader(maps, 4<<20+1))
		closeErr := maps.Close()
		if err != nil || closeErr != nil || len(data) > 4<<20 {
			return errors.New("process memory maps are unavailable")
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if len(fields) < 5 {
				return errors.New("process memory map is invalid")
			}
			if len(fields) >= 6 {
				if err := check(strings.Join(fields[5:], " "), "", fields[3]); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func bondStorageFilesystemDevice(path string) (string, error) {
	var stat unix.Stat_t
	if err := unix.Stat(path, &stat); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x:%x", unix.Major(uint64(stat.Dev)), unix.Minor(uint64(stat.Dev))), nil
}

type bondStorageMount struct{ device, root, path string }

func bondStorageMountAliases(roots []string) ([]string, error) {
	data, err := bondStorageMountInfo()
	if err != nil {
		return nil, errors.New("mount topology is unavailable")
	}
	return bondStorageMountAliasesIn(roots, data)
}

func bondStorageMounts(data []byte) ([]bondStorageMount, error) {
	if len(data) > 4<<20 {
		return nil, errors.New("mount topology is too large")
	}
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	var mounts []bondStorageMount
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 || !slices.Contains(fields, "-") || !strings.Contains(fields[2], ":") {
			return nil, errors.New("mount topology is invalid")
		}
		mount := bondStorageMount{device: fields[2], root: unescape.Replace(fields[3]), path: unescape.Replace(fields[4])}
		if !filepath.IsAbs(mount.root) || !filepath.IsAbs(mount.path) || filepath.Clean(mount.root) != mount.root || filepath.Clean(mount.path) != mount.path {
			return nil, errors.New("mount topology is invalid")
		}
		mounts = append(mounts, mount)
		if len(mounts) > 65536 {
			return nil, errors.New("mount topology is too large")
		}
	}
	return mounts, nil
}

// Translate paths by filesystem device and mount root, including foreign mount namespaces.
func bondStorageMountAliasesIn(roots []string, data []byte) ([]string, error) {
	mounts, err := bondStorageMounts(data)
	if err != nil {
		return nil, err
	}
	ownData, err := bondStorageMountInfo()
	if err != nil {
		return nil, errors.New("mount topology is unavailable")
	}
	own, err := bondStorageMounts(ownData)
	if err != nil {
		return nil, err
	}
	within := func(path, base string) (string, bool) {
		rel, err := filepath.Rel(base, path)
		return rel, err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	var result []string
	for _, root := range roots {
		best := -1
		for i, mount := range own {
			if _, ok := within(root, mount.path); ok && (best < 0 || len(mount.path) > len(own[best].path)) {
				best = i
			}
		}
		if best < 0 {
			return nil, errors.New("storage mount is unavailable")
		}
		relative, _ := within(root, own[best].path)
		underlying := filepath.Join(own[best].root, relative)
		for _, mount := range mounts {
			if mount.device != own[best].device {
				continue
			}
			if rel, ok := within(underlying, mount.root); ok {
				result = append(result, filepath.Join(mount.path, rel))
			} else if _, ok := within(mount.root, underlying); ok {
				result = append(result, mount.path)
			}
		}
	}
	slices.Sort(result)
	return slices.Compact(result), nil
}

func bondStorageOwnApply(cmd *protocol.Command, changeID string) bool {
	return cmd != nil && cmd.ManagementNetwork != nil && cmd.ManagementNetwork.Action == "apply" && cmd.ManagementNetwork.ChangeID == changeID
}

// checkBondAgentStorageIdle reads durable work after the consumer fence drains.
// An unclassified pending operation is treated as a possible storage user.
func checkBondAgentStorageIdle(ctx context.Context, s *Store, operationID string, roots []string, leaseFiles map[string]bool) error {
	f, err := os.Open(filepath.Join(s.dir, "state.json"))
	if err != nil {
		return errors.New("could not read this host's action records")
	}
	var state State
	dec := json.NewDecoder(f)
	decodeErr := dec.Decode(&state)
	var trailing any
	trailingErr := dec.Decode(&trailing)
	closeErr := f.Close()
	if closeErr != nil {
		return errors.New("could not read this host's action records")
	}
	if decodeErr != nil || !errors.Is(trailingErr, io.EOF) || state.Journal == nil {
		return errors.New("this host's action records are damaged")
	}
	for id, entry := range state.Journal {
		// The executing apply is its own journal entry (keyed by the command's OperationID,
		// not the change ID) and stays pending while this check runs.
		if id == operationID || bondStorageOwnApply(entry.Command, operationID) {
			continue
		}
		if entry.Status != "succeeded" && entry.Status != "failed" {
			return errors.New("an agent operation is unsettled")
		}
		if entry.Status == "failed" && entry.Command != nil && backupCommand(entry.Command.Kind) {
			if localBackupWorkRemains(s, *entry.Command, true) {
				return errors.New("failed backup or restore still has local work")
			}
		}
	}
	clusterBackupAuthorityMu.Lock()
	runs, err := listClusterBackupRuns(s)
	var receipts []protocol.BackupMetadataReceipt
	if err == nil {
		receipts, err = listClusterBackupMetadataReceipts(s)
	}
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		return errors.New("backup run history is unavailable")
	}
	for _, run := range runs {
		if run.Status == "pending" || run.Status == "needs_attention" {
			return errors.New("backup or restore outcome is unsettled")
		}
	}
	for _, receipt := range receipts {
		if receipt.Status == "pending" || receipt.Status == "needs_attention" {
			return errors.New("backup metadata operation is unsettled")
		}
	}
	clusterVMMu.Lock()
	vms, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return errors.New("cluster VM operation state is unavailable")
	}
	for _, vm := range vms.VMs {
		if vm.PendingStartOperationID != "" || vm.PendingUpdate != nil || vm.PendingRecovery != nil || vm.PendingSnapshot != nil || vm.PendingMigration != nil {
			return errors.New("cluster VM operation is unsettled")
		}
	}
	return checkBondStorageOpenFiles(ctx, roots, leaseFiles)
}

// affectedBondStorage returns registrations with a currently observed path through
// any selected interface. Every unknown endpoint or topology refuses the change.
func affectedBondStorage(ctx context.Context, registrations []protocol.StorageRegistration, interfaces []string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	selected := make(map[string]bool, len(interfaces))
	for _, name := range interfaces {
		if !bondStorageInterfaceName.MatchString(name) || selected[name] {
			return nil, errors.New("invalid selected storage interface")
		}
		selected[name] = true
	}
	if len(selected) == 0 {
		return nil, errors.New("no selected storage interface")
	}
	seen := map[string]bool{}
	var affected []string
	var sessions []byte
	for _, storage := range registrations {
		if storage.Tombstone {
			continue
		}
		if storage.ID == "" || seen[storage.ID] {
			return nil, errors.New("storage registration identity is ambiguous")
		}
		seen[storage.ID] = true
		var addresses []netip.Addr
		switch storage.Kind {
		case "", protocol.StorageKindLocal, protocol.StorageKindZFS:
			continue
		case protocol.StorageKindNFS, protocol.StorageKindSMB:
			var host string
			if storage.Kind == protocol.StorageKindNFS {
				if storage.Source.NFS == nil || storage.Identity.NFS == nil || storage.Identity.NFS.FilesystemID == "" || storage.Source.NFS.Server != storage.Identity.NFS.Server || storage.Source.NFS.Export != storage.Identity.NFS.Export {
					return nil, errors.New("NFS native identity is unavailable")
				}
				host = storage.Source.NFS.Server
			} else {
				if storage.Source.SMB == nil || storage.Identity.SMB == nil || storage.Identity.SMB.FilesystemID == "" || storage.Source.SMB.Server != storage.Identity.SMB.Server || storage.Source.SMB.Share != storage.Identity.SMB.Share {
					return nil, errors.New("SMB native identity is unavailable")
				}
				host = storage.Source.SMB.Server
			}
			resolved, err := bondStorageResolve(ctx, host)
			if err != nil {
				return nil, err
			}
			mounted, err := bondStorageMountAddress(ctx, storage)
			if err != nil || !slices.Contains(resolved, mounted) {
				return nil, errors.New("mounted storage address is unavailable or DNS changed")
			}
			addresses = []netip.Addr{mounted}
		case protocol.StorageKindISCSI:
			source, identity := storage.Source.ISCSI, storage.Identity.ISCSI
			if source == nil || identity == nil || source.TargetIQN == "" || source.TargetIQN != identity.TargetIQN || source.LUN != identity.LUN || source.WWID == "" || source.WWID != identity.WWID || (protocol.IsSharedLVM(storage) && identity.VolumeGroupUUID == "") {
				return nil, errors.New("iSCSI native identity is unavailable")
			}
			if sessions == nil {
				var err error
				sessions, err = bondStorageRun(ctx, "iscsiadm", "-m", "session", "-P", "1")
				if err != nil || len(sessions) == 0 || len(sessions) > 1<<20 {
					return nil, errors.New("iSCSI sessions are unavailable")
				}
			}
			var err error
			addresses, err = bondStorageSessionAddresses(ctx, sessions, source)
			if err != nil {
				return nil, err
			}
		default:
			return nil, errors.New("unknown storage kind")
		}
		uses, survives := false, false
		for _, address := range addresses {
			device, err := bondStorageRoute(ctx, address)
			if err != nil {
				return nil, err
			}
			matched, err := bondStorageDeviceUses(device, selected, map[string]bool{})
			if err != nil {
				return nil, err
			}
			uses, survives = uses || matched, survives || !matched
		}
		// A multipath LUN stays reachable while any of its paths avoids the selected interfaces.
		if uses && !(storage.Source.ISCSI.Multipath() && survives) {
			affected = append(affected, storage.ID)
		}
	}
	slices.Sort(affected)
	return affected, nil
}

func bondStorageResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	var addresses []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addresses = []netip.Addr{ip}
	} else {
		var err error
		addresses, err = bondStorageLookup(ctx, "ip", host)
		if err != nil {
			return nil, errors.New("storage DNS resolution is unavailable")
		}
	}
	if len(addresses) == 0 || len(addresses) > 256 {
		return nil, errors.New("storage address inventory is unavailable")
	}
	for i, ip := range addresses {
		if !ip.IsValid() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			return nil, errors.New("invalid storage address")
		}
		addresses[i] = ip.Unmap()
	}
	slices.SortFunc(addresses, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(addresses), nil
}

func bondStorageMountAddress(ctx context.Context, storage protocol.StorageRegistration) (netip.Addr, error) {
	if !filepath.IsAbs(storage.Path) || filepath.Clean(storage.Path) != storage.Path {
		return netip.Addr{}, errors.New("storage mount path is invalid")
	}
	out, err := bondStorageRun(ctx, "findmnt", "-J", "-T", storage.Path, "-o", "FSTYPE,OPTIONS")
	if err != nil || len(out) > 1<<20 {
		return netip.Addr{}, errors.New("storage mount observation is unavailable")
	}
	var result struct {
		Filesystems []struct {
			FSType  string `json:"fstype"`
			Options string `json:"options"`
		} `json:"filesystems"`
	}
	if json.Unmarshal(out, &result) != nil || len(result.Filesystems) != 1 {
		return netip.Addr{}, errors.New("storage mount observation is ambiguous")
	}
	fs := result.Filesystems[0]
	if storage.Kind == protocol.StorageKindNFS && fs.FSType != "nfs" && fs.FSType != "nfs4" || storage.Kind == protocol.StorageKindSMB && fs.FSType != "cifs" && fs.FSType != "smb3" {
		return netip.Addr{}, errors.New("storage mount type changed")
	}
	var address netip.Addr
	for _, option := range strings.Split(fs.Options, ",") {
		key, value, ok := strings.Cut(option, "=")
		if !ok || key != "addr" && key != "ip" {
			continue
		}
		ip, err := netip.ParseAddr(value)
		if err != nil || address.IsValid() || ip.Zone() != "" {
			return netip.Addr{}, errors.New("storage mount address is ambiguous")
		}
		address = ip.Unmap()
	}
	if !address.IsValid() {
		return netip.Addr{}, errors.New("storage mount address is unavailable")
	}
	return address, nil
}

func bondStorageRoute(ctx context.Context, address netip.Addr) (string, error) {
	// A route-get alone can conceal alternative ECMP nexthops. Refuse any
	// multipath table or non-default policy rule until all paths can be proven.
	for _, family := range []string{"-4", "-6"} {
		for _, kind := range []string{"rule", "route"} {
			args := []string{"-j", family, kind, "show"}
			if kind == "route" {
				args = append(args, "table", "all")
			}
			out, err := bondStorageRun(ctx, "ip", args...)
			var entries []map[string]json.RawMessage
			if err != nil || len(out) > 1<<20 || json.Unmarshal(out, &entries) != nil || entries == nil {
				return "", errors.New("host routing policy is unavailable")
			}
			priorities := map[int]bool{}
			for _, entry := range entries {
				if kind == "route" {
					if _, ok := entry["nexthops"]; ok {
						return "", errors.New("multipath routing is ambiguous")
					}
				} else {
					var priority int
					var source, table string
					if json.Unmarshal(entry["priority"], &priority) != nil || json.Unmarshal(entry["src"], &source) != nil || json.Unmarshal(entry["table"], &table) != nil || source != "all" || !(priority == 0 && table == "local" || priority == 32766 && table == "main" || priority == 32767 && table == "default") || len(entry) != 3 {
						return "", errors.New("policy routing is ambiguous")
					}
					if priorities[priority] {
						return "", errors.New("policy routing is ambiguous")
					}
					priorities[priority] = true
				}
			}
			if kind == "rule" && (!priorities[0] || !priorities[32766]) {
				return "", errors.New("host routing policy is incomplete")
			}
		}
	}
	out, err := bondStorageRun(ctx, "ip", "-j", "route", "get", address.String())
	var routes []struct {
		Dev      string          `json:"dev"`
		Src      string          `json:"src"`
		PrefSrc  string          `json:"prefsrc"`
		Nexthops json.RawMessage `json:"nexthops"`
		Type     string          `json:"type"`
	}
	if err != nil || len(out) > 1<<20 || json.Unmarshal(out, &routes) != nil || len(routes) != 1 || len(routes[0].Nexthops) != 0 || !bondStorageInterfaceName.MatchString(routes[0].Dev) || routes[0].Type != "" && routes[0].Type != "unicast" {
		return "", errors.New("storage route is unavailable or ambiguous")
	}
	source := routes[0].PrefSrc
	if source == "" {
		source = routes[0].Src
	}
	if ip, err := netip.ParseAddr(source); err != nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Is4() != address.Is4() {
		return "", errors.New("storage route source is unavailable")
	}
	return routes[0].Dev, nil
}

func bondStorageDeviceUses(device string, selected, visited map[string]bool) (bool, error) {
	if !bondStorageInterfaceName.MatchString(device) || visited[device] || len(visited) >= 64 {
		return false, errors.New("storage interface topology is ambiguous")
	}
	visited[device] = true
	defer delete(visited, device)
	dir := filepath.Join(bondStorageNetDir, device)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, errors.New("storage interface topology is unavailable")
	}
	uses := selected[device]
	lowers := 0
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "lower_") {
			continue
		}
		lower := strings.TrimPrefix(entry.Name(), "lower_")
		if _, err := os.Stat(filepath.Join(dir, "bridge")); err == nil {
			flags, err := os.ReadFile(filepath.Join(bondStorageNetDir, lower, "tun_flags"))
			if value, parseErr := strconv.ParseUint(strings.TrimSpace(string(flags)), 0, 32); err == nil && parseErr == nil && value&2 != 0 {
				continue
			}
		}
		lowers++
		matched, err := bondStorageDeviceUses(lower, selected, visited)
		if err != nil {
			return false, err
		}
		uses = uses || matched
	}
	if lowers == 0 {
		if _, err := os.Stat(filepath.Join(dir, "device")); err != nil {
			return false, errors.New("storage interface has unknown underlying device")
		}
	}
	return uses, nil
}

func bondStorageSessionAddresses(ctx context.Context, output []byte, source *protocol.ISCSIStorageSource) ([]netip.Addr, error) {
	type session struct {
		target    string
		fields    map[string]string
		duplicate bool
	}
	var sessions []session
	var current *session
	for _, raw := range strings.Split(string(output), "\n") {
		line := strings.TrimSpace(raw)
		if value, ok := strings.CutPrefix(line, "Target:"); ok {
			target := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(value), " (non-flash)"), " (flash)")
			sessions = append(sessions, session{target: target, fields: map[string]string{}})
			current = &sessions[len(sessions)-1]
			continue
		}
		if current == nil {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if key == "Current Portal" && current.fields["Current Portal"] != "" && current.fields["SID"] != "" {
			sessions = append(sessions, session{target: current.target, fields: map[string]string{}})
			current = &sessions[len(sessions)-1]
		}
		switch key {
		case "Current Portal", "Persistent Portal", "Iface Transport", "SID", "iSCSI Connection State", "iSCSI Session State", "Internal iscsid Session State":
			if _, exists := current.fields[key]; exists {
				current.duplicate = true
			}
			current.fields[key] = strings.TrimSpace(value)
		}
	}
	type configuredPortal struct {
		addresses []netip.Addr
		port      uint64
	}
	var configured []configuredPortal
	for _, value := range source.Portals() {
		configuredHost, configuredPort := value, "3260"
		if host, port, err := net.SplitHostPort(value); err == nil {
			configuredHost, configuredPort = host, port
		} else if strings.Count(value, ":") == 1 {
			configuredHost, configuredPort, _ = strings.Cut(value, ":")
		}
		configuredPortNumber, err := strconv.ParseUint(configuredPort, 10, 16)
		if err != nil || configuredPortNumber == 0 {
			return nil, errors.New("iSCSI configured port is invalid")
		}
		addresses, err := bondStorageResolve(ctx, configuredHost)
		if err != nil {
			return nil, err
		}
		configured = append(configured, configuredPortal{addresses, configuredPortNumber})
	}
	var addresses []netip.Addr
	seenSID := map[string]bool{}
	configuredSeen := false
	for _, session := range sessions {
		if session.target != source.TargetIQN {
			continue
		}
		f := session.fields
		sid, sidErr := strconv.ParseUint(f["SID"], 10, 64)
		if session.duplicate || sidErr != nil || sid == 0 || seenSID[f["SID"]] || f["Iface Transport"] != "tcp" || f["iSCSI Connection State"] != "LOGGED IN" || f["iSCSI Session State"] != "LOGGED_IN" || f["Internal iscsid Session State"] != "NO CHANGE" || f["Current Portal"] != f["Persistent Portal"] {
			return nil, errors.New("iSCSI session state is ambiguous")
		}
		seenSID[f["SID"]] = true
		portal, tpgt, ok := strings.Cut(f["Current Portal"], ",")
		if !ok {
			return nil, errors.New("iSCSI session portal is ambiguous")
		}
		if _, err := strconv.ParseUint(tpgt, 10, 16); err != nil {
			return nil, errors.New("iSCSI session portal is ambiguous")
		}
		host, port, err := net.SplitHostPort(portal)
		if err != nil {
			return nil, errors.New("iSCSI session portal is ambiguous")
		}
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return nil, errors.New("iSCSI session port is invalid")
		}
		address, err := netip.ParseAddr(host)
		if err != nil || address.Zone() != "" || address.IsUnspecified() || address.IsMulticast() {
			return nil, errors.New("iSCSI current portal is not an observed address")
		}
		address = address.Unmap()
		own := slices.ContainsFunc(configured, func(c configuredPortal) bool { return slices.Contains(c.addresses, address) && p == c.port })
		configuredSeen = configuredSeen || own
		// A multipath repository is cut only when all of its own paths are; a single-path one
		// counts every session of its target.
		if own || !source.Multipath() {
			addresses = append(addresses, address)
		}
	}
	if len(addresses) == 0 || !configuredSeen {
		return nil, fmt.Errorf("iSCSI configured session is unavailable")
	}
	return addresses, nil
}

// PrepareBondStorageChange fences consumers and freezes the selected native
// lease obligations before releasing any storage holder.
func PrepareBondStorageChange(ctx context.Context, s *Store, operationID string, interfaces []string) (retErr error) {
	release, err := lockBondStoragePreparation(s.dir)
	if err != nil {
		return err
	}
	defer release()
	if err := vmhost.BeginBondStorageGuard(ctx, s.dir, operationID); err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if drainErr := vmhost.BeginBondStorageGuard(cleanup, s.dir, operationID); drainErr == nil {
			return errors.Join(err, vmhost.CancelUnpreparedBondStorageGuard(cleanup, s.dir, operationID))
		}
		return err
	}
	defer func() {
		if retErr == nil {
			return
		}
		if _, err := vmhost.ReadBondStorageScope(s.dir, operationID); err == nil {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		retErr = errors.Join(retErr, vmhost.CancelUnpreparedBondStorageGuard(cleanup, s.dir, operationID))
	}()
	if saved, err := vmhost.ReadBondStorageScope(s.dir, operationID); err == nil {
		requested := slices.Clone(interfaces)
		slices.Sort(requested)
		if !slices.Equal(saved.Interfaces, requested) {
			return errors.New("storage guard has a different scope")
		}
		if err := RecoverBondStorageChange(ctx, s, operationID); err != nil {
			return err
		}
		if err := vmhost.BeginBondStorageGuard(ctx, s.dir, operationID); err != nil {
			return err
		}
	}
	membership, err := Membership(s)
	if err != nil {
		return errors.New("cluster membership is unavailable")
	}
	self, ok := clusterMemberByID(membership, s.State.HostID)
	if !ok || self.Status != "ready" || self.Generation != membership.Generation {
		return errors.New("this host is not a current ready cluster member")
	}
	backupAuthority, err := currentBondStorageBackupAuthority(ctx, s, membership)
	if err != nil {
		return err
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	registrations, checks := engine.AppliedStorage()
	if !managedVMChecksReady(checks) {
		return errors.New("storage registration inventory is unavailable")
	}
	affectedIDs, err := affectedBondStorage(ctx, registrations, interfaces)
	if err != nil {
		return err
	}
	selected := make(map[string]bool, len(affectedIDs))
	for _, id := range affectedIDs {
		selected[id] = true
	}
	sortedInterfaces := slices.Clone(interfaces)
	slices.Sort(sortedInterfaces)
	scope := vmhost.BondStorageScope{ClusterID: membership.ClusterID, HostID: s.State.HostID, MasterHostID: membership.MasterHostID, MembershipGeneration: membership.Generation, Interfaces: sortedInterfaces, BackupAuthorityDigest: backupAuthority.Digest}
	if self.Watchdog != nil {
		watchdog := *self.Watchdog
		scope.Watchdog = &watchdog
	}
	ids := []uint64{}
	if membership.StorageLease != nil {
		for _, member := range membership.Members {
			if member.Status == "ready" {
				if member.SanlockHostID == 0 {
					return errors.New("cluster sanlock host identity is unavailable")
				}
				ids = append(ids, member.SanlockHostID)
			}
		}
	}
	slices.Sort(ids)
	var affected []protocol.StorageRegistration
	var roots []string
	leaseFiles := map[string]bool{}
	var authority *vmhost.SanlockResource
	for _, registration := range registrations {
		if !selected[registration.ID] {
			continue
		}
		observed, err := validateClusterLeaseStorageAccess(ctx, registration)
		if err != nil || observed.Identity.String() != registration.Identity.String() || observed.Path != registration.Path || registration.ClusterID != membership.ClusterID {
			return errors.New("affected storage identity is unavailable")
		}
		affected = append(affected, registration)
		switch registration.Kind {
		case protocol.StorageKindSMB:
			if registration.Identity.SMB == nil {
				return errors.New("affected SMB identity is unavailable")
			}
			scope.FileRepositories = append(scope.FileRepositories, vmhost.BondStorageFileRepository{RepositoryID: registration.ID, RepositoryGeneration: registration.Generation, Kind: protocol.StorageKindSMB, Identity: registration.Identity, Path: observed.Path})
			roots = append(roots, observed.Path)
		case protocol.StorageKindNFS:
			lease := membership.StorageLease
			var repository *protocol.ClusterStorageLeaseRepository
			if lease != nil {
				if lease.Valid(membership.ClusterID) != nil || lease.PreparedGeneration == 0 {
					return errors.New("affected NFS lease configuration is unavailable")
				}
				for i := range lease.Repositories {
					if lease.Repositories[i].RepositoryID == registration.ID {
						repository = &lease.Repositories[i]
						break
					}
				}
			}
			if repository == nil {
				if err := bondStorageNoLockspaces(ctx, []string{observed.Path}); err != nil {
					return err
				}
				scope.FileRepositories = append(scope.FileRepositories, vmhost.BondStorageFileRepository{RepositoryID: registration.ID, RepositoryGeneration: registration.Generation, Kind: protocol.StorageKindNFS, Identity: registration.Identity, Path: observed.Path})
				roots = append(roots, observed.Path)
				continue
			}
			if self.SanlockHostID == 0 || repository.RepositoryGeneration != registration.Generation || repository.RepositoryIdentity.String() != registration.Identity.String() {
				return errors.New("affected NFS lease identity is unavailable or changed")
			}
			path, err := vmhost.ResolveSanlockLockspacePath(ctx, observed.Path, repository.Lockspace)
			if err != nil {
				return err
			}
			cfg := vmhost.SanlockLockspaceConfig{Lockspace: repository.Lockspace, LeasePath: path, LocalHostID: self.SanlockHostID, HostIDs: ids, IsMaster: membership.MasterHostID == s.State.HostID, IOTimeout: uint32(lease.IOTimeoutSeconds)}
			scope.NFS = append(scope.NFS, vmhost.BondStorageNFS{RepositoryID: registration.ID, RepositoryGeneration: registration.Generation, Identity: registration.Identity, Config: cfg})
			roots = append(roots, observed.Path)
			leaseFiles[path] = true
			if lease.AuthorityRepositoryID == registration.ID && membership.MasterHostID == s.State.HostID {
				resource, err := vmhost.SanlockAuthorityLease(membership.ClusterID, repository.Lockspace, observed.Path)
				if err != nil {
					return err
				}
				authority = &resource
				leaseFiles[resource.Path] = true
			}
		case protocol.StorageKindISCSI:
			if !protocol.IsSharedLVM(registration) {
				return errors.New("affected iSCSI storage is not shared LVM")
			}
			scope.VolumeGroups = append(scope.VolumeGroups, vmhost.BondStorageVolumeGroup{RepositoryID: registration.ID, RepositoryGeneration: registration.Generation, Identity: registration.Identity, Name: registration.Source.ISCSI.VolumeGroup})
		default:
			return errors.New("affected storage kind is not yet supported")
		}
	}
	slices.SortFunc(scope.FileRepositories, func(a, b vmhost.BondStorageFileRepository) int {
		return strings.Compare(a.RepositoryID, b.RepositoryID)
	})
	slices.SortFunc(scope.NFS, func(a, b vmhost.BondStorageNFS) int { return strings.Compare(a.RepositoryID, b.RepositoryID) })
	slices.SortFunc(scope.VolumeGroups, func(a, b vmhost.BondStorageVolumeGroup) int { return strings.Compare(a.RepositoryID, b.RepositoryID) })
	var backupRoots []string
	scope.BackupRepositories, backupRoots, err = prepareBondStorageBackups(ctx, s, backupAuthority, interfaces, leaseFiles)
	if err != nil {
		return err
	}
	roots = append(roots, backupRoots...)
	if len(scope.NFS)+len(scope.VolumeGroups) != 0 {
		if self.Watchdog == nil {
			return errors.New("storage watchdog identity is unavailable")
		}
		if _, err := checkSanlockWatchdogReady(ctx, *self.Watchdog); err != nil {
			return errors.New("storage watchdog is not confirmed")
		}
	}
	scope.VolumeGroups, err = engine.SnapshotBondStorageUsers(ctx, s.dir, operationID, affected, scope.VolumeGroups, func(ctx context.Context) error {
		return checkBondAgentStorageIdle(ctx, s, operationID, roots, leaseFiles)
	})
	if err != nil {
		return err
	}
	releaseAuthority := func(ctx context.Context) error {
		current, err := Membership(s)
		if err != nil || current.ClusterID != membership.ClusterID || current.Generation != membership.Generation || current.MasterHostID != membership.MasterHostID {
			return errors.New("storage authority changed during preparation")
		}
		if err := verifyBondStorageBackups(ctx, s, current, &scope); err != nil {
			return err
		}
		if authority != nil {
			status, err := vmhost.SetSanlockAuthorityLease(ctx, *authority, false)
			if err != nil || status.State != vmhost.SanlockAuthorityReleased {
				return errors.New("affected authority lease release is uncertain")
			}
		}
		return nil
	}
	return vmhost.QuiesceBondStorage(ctx, s.dir, operationID, scope, releaseAuthority)
}

// RecoverBondStorageChange revalidates the durable scope against current Core
// authority and storage observations before allowing any saved lockspace to rejoin.
func RecoverBondStorageChange(ctx context.Context, s *Store, operationID string) error {
	scope, err := vmhost.ReadBondStorageScope(s.dir, operationID)
	if err != nil {
		return err
	}
	membership, err := Membership(s)
	if err != nil || scope.MasterHostID == "" || membership.MasterHostID != scope.MasterHostID || membership.ClusterID != scope.ClusterID || s.State.HostID != scope.HostID {
		return errors.New("storage recovery membership changed or is unavailable")
	}
	self, ok := clusterMemberByID(membership, s.State.HostID)
	if !ok || self.Status != "ready" || self.Generation != membership.Generation {
		return errors.New("storage recovery host is not a current ready member")
	}
	verifyPaths := func(ctx context.Context) error {
		current, err := Membership(s)
		if err != nil || current.ClusterID != scope.ClusterID || current.MasterHostID != membership.MasterHostID {
			return errors.New("storage recovery membership changed")
		}
		if err := verifyBondStorageBackups(ctx, s, current, scope); err != nil {
			return err
		}
		member, ok := clusterMemberByID(current, s.State.HostID)
		if !ok || member.Status != "ready" || member.Generation != current.Generation || (len(scope.NFS)+len(scope.VolumeGroups) != 0 && (member.Watchdog == nil || scope.Watchdog == nil || member.Watchdog.Kind != scope.Watchdog.Kind || member.Watchdog.Device != scope.Watchdog.Device || member.Watchdog.TimeoutSeconds != scope.Watchdog.TimeoutSeconds)) {
			return errors.New("storage recovery host or watchdog identity changed")
		}
		storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
		if !managedVMChecksReady(checks) {
			return errors.New("storage recovery registrations are unavailable")
		}
		byID := make(map[string]protocol.StorageRegistration, len(storage))
		for _, item := range storage {
			byID[item.ID] = item
		}
		verify := func(id string, generation uint64, identity protocol.StorageIdentity, lockspace, path, vg string) error {
			item, ok := byID[id]
			if !ok || item.Tombstone || item.Generation != generation || item.Identity.String() != identity.String() || item.ClusterID != scope.ClusterID {
				return errors.New("storage recovery registration identity changed")
			}
			if vg != "" {
				if !protocol.IsSharedLVM(item) || item.Source.ISCSI.VolumeGroup != vg {
					return errors.New("storage recovery volume group changed")
				}
				return vmhost.InspectBondStorageLVMPath(ctx, item)
			}
			observed, err := validateClusterLeaseStorageAccess(ctx, item)
			if err != nil || observed.Identity.String() != identity.String() {
				return errors.New("storage recovery path identity is unavailable or changed")
			}
			if path != "" {
				leasePath, err := vmhost.ResolveSanlockLockspacePath(ctx, observed.Path, lockspace)
				if err != nil || leasePath != path {
					return errors.New("storage recovery lease path changed")
				}
			}
			return nil
		}
		for _, item := range scope.FileRepositories {
			registration, ok := byID[item.RepositoryID]
			if !ok || registration.Tombstone || registration.ClusterID != scope.ClusterID || registration.Kind != item.Kind || registration.Generation != item.RepositoryGeneration || registration.Identity.String() != item.Identity.String() || registration.Path != item.Path {
				return errors.New("storage recovery file repository identity changed")
			}
			observed, err := validateClusterLeaseStorageAccess(ctx, registration)
			if err != nil || observed.Identity.String() != item.Identity.String() || observed.Path != item.Path {
				return errors.New("storage recovery file repository path is unavailable or changed")
			}
			if item.Kind == protocol.StorageKindNFS {
				if err := bondStorageNoLockspaces(ctx, []string{item.Path}); err != nil {
					return err
				}
			}
		}
		for _, item := range scope.NFS {
			lease := current.StorageLease
			if lease == nil || lease.Valid(current.ClusterID) != nil || item.Config.LocalHostID != member.SanlockHostID || item.Config.IOTimeout != uint32(lease.IOTimeoutSeconds) {
				return errors.New("storage recovery lease configuration changed")
			}
			matched := false
			for _, repo := range lease.Repositories {
				if repo.RepositoryID == item.RepositoryID && repo.RepositoryGeneration == item.RepositoryGeneration && repo.RepositoryIdentity.String() == item.Identity.String() && repo.Lockspace == item.Config.Lockspace {
					matched = true
					break
				}
			}
			if !matched {
				return errors.New("storage recovery lease repository changed")
			}
			if err := verify(item.RepositoryID, item.RepositoryGeneration, item.Identity, item.Config.Lockspace, item.Config.LeasePath, ""); err != nil {
				return err
			}
		}
		for _, item := range scope.VolumeGroups {
			if err := verify(item.RepositoryID, item.RepositoryGeneration, item.Identity, "", "", item.Name); err != nil {
				return err
			}
		}
		return nil
	}
	verifyAuthority := func(ctx context.Context) error {
		if len(scope.NFS)+len(scope.VolumeGroups) == 0 {
			return nil
		}
		if self.Watchdog == nil || scope.Watchdog == nil || self.Watchdog.Kind != scope.Watchdog.Kind || self.Watchdog.Device != scope.Watchdog.Device || self.Watchdog.TimeoutSeconds != scope.Watchdog.TimeoutSeconds {
			return errors.New("storage recovery watchdog is unavailable")
		}
		if _, err := checkSanlockWatchdogReady(ctx, *self.Watchdog); err != nil {
			return errors.New("storage recovery watchdog is not confirmed")
		}
		if membership.StorageLease != nil && membership.MasterHostID == s.State.HostID {
			for _, item := range scope.NFS {
				if item.RepositoryID == membership.StorageLease.AuthorityRepositoryID {
					if membership.StorageLease.PreparedGeneration == 0 {
						return errors.New("storage authority lease is not prepared")
					}
					if err := holdClusterStorageAuthorityLease(ctx, s); err != nil {
						return err
					}
					break
				}
			}
		}
		return verifyPaths(ctx)
	}
	return vmhost.RejoinBondStorage(ctx, s.dir, operationID, verifyPaths, verifyAuthority)
}

// ReconcileBondStorageChange clears abandoned preparation or restores scoped
// storage after native management recovery reaches a terminal network state.
func ReconcileBondStorageChange(ctx context.Context, s *Store) error {
	release, err := lockBondStoragePreparation(s.dir)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return nil
	}
	if err != nil {
		return err
	}
	defer release()
	operationID, stage, hasScope, err := vmhost.BondStorageGuardState(s.dir)
	if err != nil || operationID == "" {
		return err
	}
	switch stage {
	case protocol.ManagementNetworkConfirmed, protocol.ManagementNetworkCancelled, protocol.ManagementNetworkRolledBack:
		if hasScope {
			return RecoverBondStorageChange(ctx, s, operationID)
		}
		return vmhost.CancelUnpreparedBondStorageGuard(ctx, s.dir, operationID)
	case protocol.ManagementNetworkStaged:
		if !hasScope {
			return vmhost.CancelUnpreparedBondStorageGuard(ctx, s.dir, operationID)
		}
		return nil
	case protocol.ManagementNetworkApplied:
		return nil
	default:
		return errors.New("storage guard management stage is unknown")
	}
}

// Preparation and recovery share ownership before the fence has a durable scope.
func lockBondStoragePreparation(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, "network/bond-storage-preparation.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN); _ = f.Close() }, nil
}
