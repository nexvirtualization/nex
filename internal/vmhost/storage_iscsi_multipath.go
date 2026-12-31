// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// iSCSI multipathing: a Shared iSCSI repository with additional portals logs in to every portal
// and uses its LUN through one dm-multipath device. Core owns multipath.conf. It blacklists every
// disk except the LUNs of the multipath repositories attached on this host, so multipath never
// claims a boot, ZFS, local or single-path iSCSI disk.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const multipathConfHeader = "# Written by Nex Core for Shared iSCSI multipathing; local changes are replaced.\n"

const multipathRecordHeader = "nex-multipath-v1\n"

func multipathConfPath() string { return filepath.Join(sanlockRuntimeRoot, "etc/multipath.conf") }

// multipathMapRoot holds the device nodes of multipath maps; tests point it at a scratch directory.
var multipathMapRoot = "/dev/mapper"

// multipathWWID bounds the udev ID_SERIAL Core writes into multipath.conf's regular expression,
// so it needs no quoting there.
var multipathWWID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// iscsiMultipathNodeSettings let a failed path give up its I/O to the other paths within about
// 15 seconds, well inside sanlock's 80 second lease.
var iscsiMultipathNodeSettings = [][2]string{
	{"node.conn[0].timeo.noop_out_interval", "5"},
	{"node.conn[0].timeo.noop_out_timeout", "5"},
	{"node.session.timeo.replacement_timeout", "5"},
}

// MultipathAvailable is whether this host can use a multipath Shared iSCSI repository.
func MultipathAvailable() bool {
	if !SharedLVMAvailable() {
		return false
	}
	for _, tool := range []string{"multipath", "multipathd"} {
		if _, err := sharedLVMTool(tool); err != nil {
			return false
		}
	}
	return true
}

func multipathConf(wwids []string) string {
	conf := multipathConfHeader + `defaults {
	user_friendly_names no
	find_multipaths no
	polling_interval 5
	path_grouping_policy group_by_prio
	detect_prio yes
	path_selector "service-time 0"
	failback immediate
}
# Overrides beat multipath's built-in settings for each array model, which can queue I/O for ever
# without a path, and keep kpartx from mapping an old partition table on a reused LUN.
overrides {
	no_path_retry 8
	skip_kpartx yes
}
blacklist {
	wwid ".*"
}
`
	if len(wwids) > 0 {
		conf += "blacklist_exceptions {\n\twwid \"^(" + strings.Join(wwids, "|") + ")$\"\n}\n"
	}
	return conf
}

// iscsiPaths gives each portal its own single-portal view of the source, which the per-portal
// node, owner and session functions take. A single-path source is its own only view.
func iscsiPaths(v *protocol.ISCSIStorageSource) []*protocol.ISCSIStorageSource {
	if !v.Multipath() {
		return []*protocol.ISCSIStorageSource{v}
	}
	var paths []*protocol.ISCSIStorageSource
	for _, portal := range v.Portals() {
		path := *v
		path.Portal, path.AdditionalPortals = portal, nil
		paths = append(paths, &path)
	}
	return paths
}

// iscsiPortalKey is a portal's canonical host:port, or its raw form when it does not parse.
func iscsiPortalKey(portal string) string {
	if canonical, err := canonicalISCSIPortal(portal); err == nil {
		return canonical
	}
	return strings.ToLower(iscsiPortalAddress(portal))
}

// iscsiPortalsOverlap reports whether two sources of one target share any portal, and so a
// session and its node settings.
func iscsiPortalsOverlap(a, b *protocol.ISCSIStorageSource) bool {
	return a.TargetIQN == b.TargetIQN && slices.ContainsFunc(a.Portals(), func(x string) bool {
		return slices.ContainsFunc(b.Portals(), func(y string) bool { return iscsiPortalKey(x) == iscsiPortalKey(y) })
	})
}

func setISCSIMultipathTimeouts(ctx context.Context, v *protocol.ISCSIStorageSource) error {
	for _, setting := range iscsiMultipathNodeSettings {
		if _, err := nativeRun(ctx, "iscsiadm", "-m", "node", "-T", v.TargetIQN, "-p", v.Portal, "--op", "update", "-n", setting[0], "-v", setting[1]); err != nil {
			return fmt.Errorf("configure iSCSI path timeouts on %s: %w", v.Portal, err)
		}
	}
	return nil
}

// multipathRecordPath holds the multipath WWID of one multipath LUN attached on this host. The
// records are the exception list of multipath.conf.
func multipathRecordPath(ctx context.Context, v *protocol.ISCSIStorageSource) string {
	root, _ := ctx.Value(storageOwnerRootKey{}).(string)
	if root == "" {
		root = iscsiOwnerRoot
	}
	return filepath.Join(root, "multipath", "lun-"+canonicalWWID(v.WWID))
}

func readMultipathRecord(path string) (string, error) {
	b, err := readSmall(path, 1<<12)
	if err != nil {
		return "", err
	}
	wwid, ok := strings.CutPrefix(string(b), multipathRecordHeader+"wwid=")
	wwid, end := strings.CutSuffix(wwid, "\n")
	if !ok || !end || !multipathWWID.MatchString(wwid) {
		return "", fmt.Errorf("multipath record %s is malformed", path)
	}
	return wwid, nil
}

// applyMultipathConf writes multipath.conf from the recorded LUNs, except the record named by
// without, makes sure multipathd runs, and has it reload the file so it builds or drops maps.
func applyMultipathConf(ctx context.Context, records, without string) error {
	entries, err := os.ReadDir(records)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var wwids []string
	for _, entry := range entries {
		if filepath.Join(records, entry.Name()) == without {
			continue
		}
		wwid, err := readMultipathRecord(filepath.Join(records, entry.Name()))
		if err != nil {
			return err
		}
		if !slices.Contains(wwids, wwid) {
			wwids = append(wwids, wwid)
		}
	}
	slices.Sort(wwids)
	path, want := multipathConfPath(), multipathConf(wwids)
	if current, err := os.ReadFile(path); err != nil || string(current) != want {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}
		if err := AtomicWrite(path, []byte(want), 0644); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
	}
	if err := enableUnitsNow(ctx, "multipathd.service"); err != nil {
		return fmt.Errorf("enable multipathd: %w", err)
	}
	if _, err := nativeRun(ctx, "multipathd", "reconfigure"); err != nil {
		return fmt.Errorf("reload multipath configuration: %w", err)
	}
	return nil
}

// attachISCSIMultipath records the LUN's multipath WWID, lets multipathd build its map, and waits
// until every present path disk sits under that map. added reports a new record, which a failed
// preparation removes again.
func attachISCSIMultipath(ctx context.Context, v *protocol.ISCSIStorageSource) (added bool, err error) {
	wwid, err := waitISCSIBlocks(ctx, func(raw []byte) (string, error) { return iscsiMultipathWWID(ctx, raw, v) })
	if err != nil {
		return false, err
	}
	record := multipathRecordPath(ctx, v)
	recorded, err := readMultipathRecord(record)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err = os.MkdirAll(filepath.Dir(record), 0700); err == nil {
			err = atomicWrite(record, []byte(multipathRecordHeader+"wwid="+wwid+"\n"))
		}
		if err != nil {
			return false, err
		}
		added = true
	case err != nil:
		return false, err
	case recorded != wwid:
		return false, fmt.Errorf("the iSCSI LUN reports multipath identity %s, but this host recorded %s", wwid, recorded)
	}
	if err = applyMultipathConf(ctx, filepath.Dir(record), ""); err != nil {
		return added, err
	}
	_, err = waitISCSIBlocks(ctx, func(raw []byte) (iscsiBlock, error) {
		m, _, err := iscsiMultipathMap(raw, v)
		if err == nil && m.Path != "/dev/mapper/"+wwid {
			err = fmt.Errorf("the iSCSI LUN's multipath device is %s, not /dev/mapper/%s", m.Path, wwid)
		}
		return m, err
	})
	return added, err
}

// detachISCSIMultipath removes this host's multipath device of the LUN, then its exception, and
// last its record, so a retry after a crash or reboot at any step still knows the device. It stops
// while something holds the device open.
func detachISCSIMultipath(ctx context.Context, v *protocol.ISCSIStorageSource) error {
	record := multipathRecordPath(ctx, v)
	wwid, err := readMultipathRecord(record)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	device := filepath.Join(multipathMapRoot, wwid)
	if _, err := os.Lstat(device); err == nil {
		if _, err := nativeRun(ctx, "multipath", "-f", wwid); err != nil {
			return fmt.Errorf("cannot remove multipath device %s; it is probably still in use on this host: %w", wwid, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := applyMultipathConf(ctx, filepath.Dir(record), record); err != nil {
		return err
	}
	if _, err := os.Lstat(device); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("multipath device %s is still present after its removal; check `multipath -ll` on this host and retry", wwid)
	}
	if err := os.Remove(record); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// reconnectISCSIPaths logs in again through each portal of a multipath repository that has no
// session, such as a path that was down when the repository attached: open-iscsi only reconnects
// sessions that were once up. multipathd adds a new path to the existing device by itself.
func reconnectISCSIPaths(ctx context.Context, s protocol.StorageRegistration) error {
	if s.StorageKind() != protocol.StorageKindISCSI {
		return nil
	}
	v, err := validISCSI(s)
	if err != nil || !v.Multipath() {
		return err
	}
	if _, err := readMultipathRecord(multipathRecordPath(ctx, v)); err != nil {
		return nil // not attached on this host; readiness reports it
	}
	var errs []error
	added := false
	for _, path := range iscsiPaths(v) {
		if !nexISCSINode(ctx, path) {
			continue
		}
		loggedIn, err := loginISCSIPath(ctx, path)
		if err != nil {
			errs = append(errs, fmt.Errorf("cannot connect through %s: %w", path.Portal, err))
		}
		added = added || loggedIn
	}
	if added {
		if _, err := waitISCSIBlocks(ctx, func(raw []byte) (iscsiBlock, error) {
			m, _, err := iscsiMultipathMap(raw, v)
			return m, err
		}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// waitISCSIBlocks gives udev a bounded chance to publish the block devices find looks for.
func waitISCSIBlocks[T any](ctx context.Context, find func([]byte) (T, error)) (T, error) {
	var zero T
	var last error
	for attempt := 0; attempt < 12; attempt++ {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		if _, err := nativeRun(ctx, "udevadm", "settle", "--timeout=2"); err != nil {
			if contextErr := ctx.Err(); contextErr != nil {
				return zero, contextErr
			}
			last = fmt.Errorf("iSCSI disks did not finish appearing: %w", err)
			continue
		}
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		out, err := nativeRun(ctx, "lsblk", "--json", "--tree", "--output", "PATH,TYPE,UUID,WWN,FSTYPE,HCTL")
		if contextErr := ctx.Err(); contextErr != nil {
			return zero, contextErr
		}
		if err != nil {
			last = err
			continue
		}
		found, err := find(out)
		if err == nil {
			return found, nil
		}
		last = err
		if attempt < 11 {
			// settle drains the current queue; it does not wait for an iSCSI login's
			// later device event. Keep the retry bounded and cancellable.
			select {
			case <-ctx.Done():
				return zero, ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	return zero, last
}

// iscsiPathDisks lists the SCSI disks of the registration's LUN, one per logged-in path.
func iscsiPathDisks(raw []byte, v *protocol.ISCSIStorageSource) ([]iscsiBlock, error) {
	var list iscsiBlockList
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, errors.New("invalid lsblk output")
	}
	var disks []iscsiBlock
	for _, b := range list.BlockDevices {
		if b.Type == "disk" && b.Path != "" && canonicalWWID(b.WWN) == canonicalWWID(v.WWID) && iscsiHCTLMatches(b.HCTL, v.LUN) {
			disks = append(disks, b)
		}
	}
	return disks, nil
}

// iscsiMultipathWWID reads the multipath WWID, udev's ID_SERIAL, of every path disk of the LUN.
// All of them must agree.
func iscsiMultipathWWID(ctx context.Context, raw []byte, v *protocol.ISCSIStorageSource) (string, error) {
	disks, err := iscsiPathDisks(raw, v)
	if err != nil {
		return "", err
	}
	if len(disks) == 0 {
		return "", errors.New("no path to the iSCSI LUN has appeared on this host")
	}
	var wwid string
	for _, disk := range disks {
		out, err := nativeRun(ctx, "udevadm", "info", "--query=property", "--name", disk.Path)
		if err != nil {
			return "", fmt.Errorf("read the identity of %s: %w", disk.Path, err)
		}
		serial := ""
		for _, line := range strings.Split(string(out), "\n") {
			if value, ok := strings.CutPrefix(line, "ID_SERIAL="); ok {
				serial = value
			}
		}
		if !multipathWWID.MatchString(serial) || wwid != "" && serial != wwid {
			return "", errors.New("the paths to the iSCSI LUN do not report one multipath identity")
		}
		wwid = serial
	}
	return wwid, nil
}

// iscsiMultipathMap finds the one multipath device every path disk of the LUN sits under.
func iscsiMultipathMap(raw []byte, v *protocol.ISCSIStorageSource) (iscsiBlock, []iscsiBlock, error) {
	disks, err := iscsiPathDisks(raw, v)
	if err != nil {
		return iscsiBlock{}, nil, err
	}
	if len(disks) == 0 {
		return iscsiBlock{}, nil, errors.New("no path to the iSCSI LUN is present on this host")
	}
	var m iscsiBlock
	for i, disk := range disks {
		if len(disk.Children) != 1 || disk.Children[0].Type != "mpath" || disk.Children[0].Path == "" || i > 0 && disk.Children[0].Path != m.Path {
			return iscsiBlock{}, nil, errors.New("every path to the iSCSI LUN must sit under one multipath device")
		}
		m = disk.Children[0]
	}
	return m, disks, nil
}

type iscsiAttachedDisk struct {
	portal, hctl, path, state string
}

var iscsiAttachedSCSI = regexp.MustCompile(`^scsi([0-9]+) Channel ([0-9]+) Id ([0-9]+) Lun: ([0-9]+)$`)
var iscsiAttachedDiskLine = regexp.MustCompile(`^Attached scsi disk ([A-Za-z0-9]+)\s+State: (\S+)$`)

// iscsiAttachedDisks lists the disks `iscsiadm -m session -P 3` shows for the target's LUN, each
// with the canonical portal of its session.
func iscsiAttachedDisks(raw []byte, target string, lun uint64) ([]iscsiAttachedDisk, error) {
	var current, portal, hctl string
	var disks []iscsiAttachedDisk
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if value, ok := strings.CutPrefix(line, "Target:"); ok {
			current, _ = iscsiMonitorTarget(strings.TrimSpace(value))
			portal, hctl = "", ""
		}
		if value, ok := strings.CutPrefix(line, "Current Portal:"); ok {
			portal, _ = canonicalSessionPortal(strings.TrimSpace(value))
			hctl = ""
		}
		if m := iscsiAttachedSCSI.FindStringSubmatch(line); m != nil {
			for n := 1; n < len(m); n++ {
				value, err := strconv.ParseUint(m[n], 10, 64)
				if err != nil {
					return nil, errors.New("invalid iSCSI SCSI address")
				}
				m[n] = strconv.FormatUint(value, 10)
			}
			hctl = strings.Join(m[1:], ":")
		}
		if m := iscsiAttachedDiskLine.FindStringSubmatch(line); m != nil && current == target && iscsiHCTLMatches(hctl, lun) {
			disks = append(disks, iscsiAttachedDisk{portal: portal, hctl: hctl, path: "/dev/" + m[1], state: m[2]})
		}
	}
	return disks, nil
}

// ISCSIPathStatuses reports each portal's path to a multipath repository's LUN on this host, and
// nothing for a single-path repository.
func ISCSIPathStatuses(ctx context.Context, s protocol.StorageRegistration) ([]protocol.ISCSIPathStatus, error) {
	v, err := validISCSI(s)
	if err != nil || !v.Multipath() {
		return nil, err
	}
	wwid, err := readMultipathRecord(multipathRecordPath(ctx, v))
	if err != nil {
		return nil, errors.New("this host has no multipath device recorded for the repository")
	}
	sessions, err := nativeRun(ctx, "iscsiadm", "-m", "session", "-P", "3")
	if err != nil && !iscsiNoActiveSessionsError(err) {
		return nil, fmt.Errorf("query iSCSI sessions: %w", err)
	}
	disks, err := iscsiAttachedDisks(sessions, v.TargetIQN, v.LUN)
	if err != nil {
		return nil, err
	}
	out, err := nativeRun(ctx, "multipathd", "show", "paths", "raw", "format", "%d %m %t")
	if err != nil {
		return nil, fmt.Errorf("query multipath paths: %w", err)
	}
	inMap := map[string]string{} // path device -> dm state, for paths of this LUN's map
	for _, line := range strings.Split(string(out), "\n") {
		if fields := strings.Fields(line); len(fields) == 3 && fields[1] == wwid {
			inMap["/dev/"+fields[0]] = fields[2]
		}
	}
	statuses := make([]protocol.ISCSIPathStatus, 0, len(v.Portals()))
	for _, portal := range v.Portals() {
		state := "missing"
		for _, disk := range disks {
			if disk.portal != iscsiPortalKey(portal) {
				continue
			}
			if inMap[disk.path] == "active" {
				state = "active"
			} else if state == "missing" {
				state = "failed"
			}
		}
		statuses = append(statuses, protocol.ISCSIPathStatus{Portal: portal, State: state})
	}
	return statuses, nil
}
