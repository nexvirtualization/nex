// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var iscsiUUID = regexp.MustCompile(`^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$`)
var iscsiWWID = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

func canonicalWWID(value string) string {
	return strings.TrimPrefix(strings.ToLower(value), "0x")
}

const nexISCSINodeMarker = "# Managed by Nex Core; remove through Nex storage detach.\n"

var ErrISCSIUnmanagedSession = errors.New("refusing to change an unmanaged iSCSI session")

var iscsiNodeRoot = "/var/lib/iscsi/nodes"
var iscsiOwnerRoot = filepath.Join(os.TempDir(), "nex-iscsi-owners") // direct-helper/test fallback; Core supplies its state root.

type iscsiBlock struct {
	Path     string       `json:"path"`
	Type     string       `json:"type"`
	UUID     string       `json:"uuid"`
	WWN      string       `json:"wwn"`
	FSType   string       `json:"fstype"`
	HCTL     string       `json:"hctl"`
	Children []iscsiBlock `json:"children"`
}

type iscsiBlockList struct {
	BlockDevices []iscsiBlock `json:"blockdevices"`
}

func validISCSI(s protocol.StorageRegistration) (*protocol.ISCSIStorageSource, error) {
	v := s.Source.ISCSI
	if s.StorageKind() != protocol.StorageKindISCSI || v == nil || s.Source.NFS != nil || s.Source.ZFS != nil || s.Source.SMB != nil ||
		v.Portal == "" || len(v.Portal) > 253 || strings.Count(v.Portal, ":") > 1 || strings.ContainsAny(v.Portal, "/\\\x00 \t\r\n") ||
		!protocol.ValidISCSITarget(v.TargetIQN) ||
		!iscsiWWID.MatchString(v.WWID) {
		return nil, errors.New("invalid iSCSI storage source")
	}
	if !protocol.IsSharedLVM(s) || !sharedVolumeGroupName.MatchString(v.VolumeGroup) || (s.Path != "" && s.Path != sharedLVMPath(v)) ||
		s.CredentialReceipt != "" || s.CredentialPresent || s.CredentialRequestID != "" {
		return nil, errors.New("invalid shared LVM iSCSI storage source or credentials")
	}
	if len(v.AdditionalPortals) > protocol.MaxISCSIAdditionalPortals {
		return nil, errors.New("invalid iSCSI storage source")
	}
	for i, portal := range v.AdditionalPortals {
		canonical, err := canonicalISCSIPortal(portal)
		if err != nil || canonical != portal || slices.ContainsFunc(v.Portals()[:i+1], func(p string) bool { return iscsiPortalKey(p) == canonical }) {
			return nil, errors.New("invalid iSCSI storage source")
		}
	}
	if s.Identity.ISCSI != nil {
		i := s.Identity.ISCSI
		if i.TargetIQN != v.TargetIQN || i.LUN != v.LUN || canonicalWWID(i.WWID) != canonicalWWID(v.WWID) {
			return nil, errors.New("iSCSI storage identity does not match source")
		}
	}
	return v, nil
}

// prepareISCSI attaches the cluster's existing shared LVM repository, or initializes it only
// with the durable confirmed initialization intent.
func prepareISCSI(ctx context.Context, s protocol.StorageRegistration) (access storageAccess, retErr error) {
	v, err := validISCSI(s)
	if err != nil {
		return storageAccess{}, err
	}
	// Replay observes an already attached, identity-matching repository before logging in.
	if !storageRemountAllowed(ctx) {
		if access, inspectErr := inspectISCSI(ctx, s); inspectErr == nil {
			return access, nil
		}
	}
	paths := iscsiPaths(v)
	changes := make([]iscsiNodeChange, len(paths))
	loggedIn := make([]bool, len(paths))
	// A session that is already up means the multipath device predates this preparation, so a
	// failed preparation leaves it alone.
	hadSession := false
	if v.Multipath() {
		if hadSession, err = iscsiSessionActive(ctx, v); err != nil {
			return storageAccess{}, err
		}
	}
	multipathAdded := false
	completed := false
	defer func() {
		if completed {
			return
		}
		cleanupCtx := storageCleanupContext(ctx)
		if multipathAdded || v.Multipath() && !hadSession {
			if rollbackErr := detachISCSIMultipath(cleanupCtx, v); rollbackErr != nil {
				retErr = errors.Join(retErr, fmt.Errorf("%w: remove the multipath device of the failed iSCSI preparation: %v", ErrStorageRollbackUncertain, rollbackErr))
				return // keep the paths under the map
			}
		}
		for i, path := range paths {
			pathStorage := s
			pathStorage.Source.ISCSI = path
			if rollbackErr := rollbackISCSI(cleanupCtx, pathStorage, loggedIn[i], changes[i].nodeCreated); rollbackErr != nil {
				retErr = errors.Join(retErr, fmt.Errorf("%w: clean up failed iSCSI preparation: %v", ErrStorageRollbackUncertain, rollbackErr))
			}
		}
	}()
	var missing []error
	for i, path := range paths {
		changes[i], err = configureISCSINode(ctx, path)
		if err != nil {
			if rollbackErr := changes[i].rollback(storageCleanupContext(ctx), path); rollbackErr != nil {
				err = errors.Join(err, fmt.Errorf("restore iSCSI node configuration: %w", rollbackErr))
			}
			changes[i] = iscsiNodeChange{}
			return storageAccess{}, err
		}
		if v.Multipath() {
			if err = setISCSIMultipathTimeouts(ctx, path); err != nil {
				return storageAccess{}, err
			}
		}
		// A multipath LUN is usable through any one path; the others report missing.
		if loggedIn[i], err = loginISCSIPath(ctx, path); err != nil {
			if !v.Multipath() {
				return storageAccess{}, err
			}
			missing = append(missing, err)
		}
		if _, err = nativeRun(ctx, "iscsiadm", "-m", "node", "-T", path.TargetIQN, "-p", path.Portal, "--op", "update", "-n", "node.startup", "-v", "automatic"); err != nil {
			return storageAccess{}, fmt.Errorf("configure iSCSI startup: %w", err)
		}
	}
	if len(missing) == len(paths) {
		return storageAccess{}, errors.Join(missing...)
	}
	if v.Multipath() {
		if multipathAdded, err = attachISCSIMultipath(ctx, v); err != nil {
			return storageAccess{}, err
		}
	}
	access, err = prepareSharedLVM(ctx, s)
	if err != nil && (slices.Contains(loggedIn, true) || slices.ContainsFunc(changes, func(c iscsiNodeChange) bool { return c.nodeCreated }) || multipathAdded) {
		// A timed-out lockstart may still be queued in lvmlockd. Only a successful stop settles it.
		cleanupCtx := storageCleanupContext(ctx)
		var stopErr error
		if errors.Is(err, ErrStorageRollbackUncertain) {
			_, stopErr = nativeRun(cleanupCtx, "vgchange", "--lockstop", v.VolumeGroup)
		} else {
			stopErr = stopSharedLVMLockspace(cleanupCtx, v.VolumeGroup)
		}
		if stopErr != nil {
			completed = true // retain the node and session under the possible lockspace
			return storageAccess{}, errors.Join(err, fmt.Errorf("%w: leave the lockspace of the failed shared LVM preparation: %v", ErrStorageRollbackUncertain, stopErr))
		}
	}
	completed = err == nil
	return access, err
}

// loginISCSIPath logs in to one portal unless its session is already up. loggedIn reports a new
// login, which a failed preparation undoes.
func loginISCSIPath(ctx context.Context, v *protocol.ISCSIStorageSource) (loggedIn bool, err error) {
	active, sessionErr := iscsiSessionActive(ctx, v)
	if sessionErr != nil {
		return false, fmt.Errorf("query iSCSI session before login: %w", sessionErr)
	}
	if active {
		return false, nil
	}
	if _, err = nativeRun(ctx, "iscsiadm", "-m", "node", "-T", v.TargetIQN, "-p", v.Portal, "--login"); err != nil {
		// iscsid can establish the automatic node session between the preflight
		// query and login. Its documented session-exists exit 15 is acceptable only when an immediate exact
		// session query proves this target is now connected; later LUN/mount
		// identity checks still decide whether it is usable.
		if !iscsiSessionExistsError(err) {
			return false, fmt.Errorf("iSCSI login failed: %w", err)
		}
		active, sessionErr = iscsiSessionActive(ctx, v)
		if sessionErr != nil {
			return false, fmt.Errorf("iSCSI login failed and session is ambiguous: %w", sessionErr)
		}
		if !active {
			return false, fmt.Errorf("iSCSI login failed: %w", err)
		}
		return false, nil
	}
	return true, nil
}

func iscsiSessionExistsError(err error) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitCode() == 15
}

// waitSharedLVMPhysicalVolume gives udev a bounded chance to publish the registered LUN's PV.
func waitSharedLVMPhysicalVolume(ctx context.Context, v *protocol.ISCSIStorageSource) (iscsiPhysicalVolumeInfo, error) {
	return waitISCSIBlocks(ctx, func(raw []byte) (iscsiPhysicalVolumeInfo, error) { return sharedLVMPhysicalVolume(raw, v, v.LUN) })
}

type iscsiNodeChange struct {
	nodeCreated bool
}

func (c iscsiNodeChange) rollback(ctx context.Context, v *protocol.ISCSIStorageSource) error {
	if c.nodeCreated {
		return deleteISCSINode(ctx, v)
	}
	return nil
}

func configureISCSINode(ctx context.Context, v *protocol.ISCSIStorageSource) (iscsiNodeChange, error) {
	path := iscsiNodePath(v)
	if _, err := os.Lstat(path); err == nil {
		config, readErr := readSmall(path, 1<<20)
		if readErr != nil || (!strings.Contains(string(config), nexISCSINodeMarker) && !nexISCSINodeOwned(ctx, v)) {
			return iscsiNodeChange{}, errors.New("refusing to overwrite an existing iSCSI node configuration")
		}
		if !iscsiNodeWithoutAuth(config) {
			return iscsiNodeChange{}, errors.New("iSCSI node must use target access control without CHAP credentials")
		}
		if err := writeNexISCSIOwner(ctx, v); err != nil {
			return iscsiNodeChange{}, err
		}
		return iscsiNodeChange{}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return iscsiNodeChange{}, err
	}
	// A record that knows its portal group (left by a SendTargets discovery, for example) sits at
	// <portal>,<tpgt>/<iface>; `--op new` would rewrite that record instead of creating Core's.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return iscsiNodeChange{}, err
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), filepath.Base(path)+",") {
			return iscsiNodeChange{}, fmt.Errorf("refusing to overwrite an existing iSCSI node configuration for %s on %s, made outside Nex (for example by a discovery); remove it on this host with `iscsiadm -m node -T %s -p %s --op delete` and retry", v.TargetIQN, v.Portal, v.TargetIQN, v.Portal)
		}
	}
	if active, err := iscsiSessionActive(ctx, v); err != nil {
		return iscsiNodeChange{}, err
	} else if active {
		return iscsiNodeChange{}, ErrISCSIUnmanagedSession
	}
	if _, err := nativeRun(ctx, "iscsiadm", "-m", "node", "-T", v.TargetIQN, "-p", v.Portal, "--op", "new"); err != nil {
		return iscsiNodeChange{}, fmt.Errorf("create iSCSI node: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return iscsiNodeChange{nodeCreated: true}, errors.New("created iSCSI node configuration is unavailable")
	}
	config, err := readSmall(path, 1<<20)
	if err != nil {
		return iscsiNodeChange{nodeCreated: true}, err
	}
	if !iscsiNodeWithoutAuth(config) {
		return iscsiNodeChange{nodeCreated: true}, errors.New("iSCSI node must use target access control without CHAP credentials")
	}
	if err := atomicWrite(path, nexISCSINodeConfig(config)); err != nil {
		return iscsiNodeChange{nodeCreated: true}, err
	}
	if err := writeNexISCSIOwner(ctx, v); err != nil {
		return iscsiNodeChange{nodeCreated: true}, err
	}
	return iscsiNodeChange{nodeCreated: true}, nil
}

func iscsiNodeWithoutAuth(config []byte) bool {
	var method, username, password, usernameIn, passwordIn string
	for _, line := range strings.Split(string(config), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "node.session.auth.authmethod":
			method = value
		case "node.session.auth.username":
			username = value
		case "node.session.auth.password":
			password = value
		case "node.session.auth.username_in":
			usernameIn = value
		case "node.session.auth.password_in":
			passwordIn = value
		}
	}
	return (method == "" || method == "None") && username == "" &&
		password == "" && usernameIn == "" && passwordIn == ""
}

func nexISCSINodeConfig(config []byte) []byte {
	if i := strings.Index(string(config), nexISCSINodeMarker); i >= 0 {
		config = config[:i]
	}
	config = []byte(strings.TrimRight(string(config), "\n"))
	config = append(config, '\n')
	config = append(config, nexISCSINodeMarker...)
	return config
}

// iscsiSessionActive reports whether any portal of the source has a session to its target.
func iscsiSessionActive(ctx context.Context, v *protocol.ISCSIStorageSource) (bool, error) {
	out, err := nativeRun(ctx, "iscsiadm", "-m", "session", "-P", "1")
	if err != nil {
		// open-iscsi uses this exact diagnostic when session mode has no sessions.
		// Any other failure is ambiguous and must stop mutations; `-T`/`-p` are not
		// accepted filters in Debian's session mode.
		if iscsiNoActiveSessionsError(err) {
			return false, nil
		}
		return false, fmt.Errorf("query iSCSI sessions: %w", err)
	}
	return iscsiSessionListed(out, v), nil
}

func canonicalISCSIPortal(portal string) (string, error) {
	if portal == "" || len(portal) > 253 || strings.Count(portal, ":") > 1 || strings.ContainsAny(portal, "/\\\x00 \t\r\n") {
		return "", errors.New("invalid iSCSI portal")
	}
	portal = iscsiPortalAddress(portal)
	host, port, ok := strings.Cut(portal, ":")
	if !ok || host == "" || !iscsiPort(port) {
		return "", errors.New("invalid iSCSI portal")
	}
	for _, c := range host {
		if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '.' && c != '-' {
			return "", errors.New("invalid iSCSI portal")
		}
	}
	p, _ := strconv.ParseUint(port, 10, 16)
	return strings.ToLower(host) + ":" + strconv.FormatUint(p, 10), nil
}

type strictISCSISessionInfo struct {
	target, currentPortal, persistentPortal       string
	transport, sid, connectionState, sessionState string
	daemonState                                   string
	duplicate                                     bool
}

func strictISCSISession(out []byte, portal, target string) error {
	var sessions []strictISCSISessionInfo
	var current *strictISCSISessionInfo
	finish := func() {
		if current != nil {
			sessions = append(sessions, *current)
			current = nil
		}
	}
	for _, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(raw)
		if value, ok := strings.CutPrefix(line, "Target:"); ok {
			finish()
			target, valid := iscsiMonitorTarget(strings.TrimSpace(value))
			if !valid {
				// Do not allow a malformed record to lend fields to the next one.
				current = &strictISCSISessionInfo{duplicate: true}
				continue
			}
			current = &strictISCSISessionInfo{target: target}
			continue
		}
		if current == nil {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if key == "Current Portal" && current.currentPortal != "" && current.sid != "" {
			// open-iscsi prints the target once and then each portal's session under it.
			sessionTarget := current.target
			finish()
			current = &strictISCSISessionInfo{target: sessionTarget, duplicate: sessionTarget == ""}
		}
		switch key {
		case "Current Portal":
			current.duplicate = current.duplicate || current.currentPortal != ""
			current.currentPortal = value
		case "Persistent Portal":
			current.duplicate = current.duplicate || current.persistentPortal != ""
			current.persistentPortal = value
		case "Iface Transport":
			current.duplicate = current.duplicate || current.transport != ""
			current.transport = value
		case "SID":
			current.duplicate = current.duplicate || current.sid != ""
			current.sid = value
		case "iSCSI Connection State":
			current.duplicate = current.duplicate || current.connectionState != ""
			current.connectionState = value
		case "iSCSI Session State":
			current.duplicate = current.duplicate || current.sessionState != ""
			current.sessionState = value
		case "Internal iscsid Session State":
			current.duplicate = current.duplicate || current.daemonState != ""
			current.daemonState = value
		}
	}
	finish()

	matches := 0
	seenSID := make(map[string]struct{})
	for _, session := range sessions {
		if session.target != target {
			continue
		}
		currentPortal, currentErr := canonicalSessionPortal(session.currentPortal)
		persistentPortal, persistentErr := canonicalSessionPortal(session.persistentPortal)
		// Every record for the requested IQN is accountable: an incomplete
		// alternate portal cannot be ignored and then hidden by one healthy
		// selected-pair record. A different well-formed portal is allowed as a
		// separate transport identity, but never counted as the selected pair.
		if session.duplicate || currentErr != nil || persistentErr != nil || currentPortal != persistentPortal || session.transport == "" || !iscsiDecimal(session.sid) || session.connectionState == "" || session.sessionState == "" || session.daemonState == "" {
			return errors.New("iSCSI requested-target session is malformed")
		}
		if _, duplicateSID := seenSID[session.sid]; duplicateSID {
			return errors.New("iSCSI requested-target session ID is ambiguous")
		}
		seenSID[session.sid] = struct{}{}
		if currentPortal != portal {
			continue
		}
		matches++
		if session.transport != "tcp" || session.connectionState != "LOGGED IN" || session.sessionState != "LOGGED_IN" || session.daemonState != "NO CHANGE" {
			return errors.New("iSCSI session is not an exact active software TCP session")
		}
	}
	if matches != 1 {
		return errors.New("iSCSI session is missing or ambiguous")
	}
	return nil
}

// iscsiadm -m session -P 1 emits the target at the start of each record and
// appends this known qualifier on Debian's non-flash initiator.
func iscsiMonitorTarget(value string) (string, bool) {
	if strings.HasSuffix(value, " (non-flash)") {
		value = strings.TrimSuffix(value, " (non-flash)")
	} else if strings.HasSuffix(value, " (flash)") {
		value = strings.TrimSuffix(value, " (flash)")
	}
	return value, protocol.ValidISCSITarget(value)
}

func canonicalSessionPortal(value string) (string, error) {
	return canonicalISCSIPortal(iscsiSessionPortal(value))
}

func iscsiNoActiveSessionsError(err error) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitCode() == 21
}

func iscsiSessionListed(out []byte, v *protocol.ISCSIStorageSource) bool {
	var target string
	for _, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(raw)
		if value, ok := strings.CutPrefix(line, "Target:"); ok {
			target = strings.TrimSpace(value)
			target = strings.TrimSuffix(target, " (non-flash)")
			target = strings.TrimSuffix(target, " (flash)")
			continue
		}
		if value, ok := strings.CutPrefix(line, "Current Portal:"); ok && target == v.TargetIQN {
			portal := iscsiSessionPortal(strings.TrimSpace(value))
			if slices.ContainsFunc(v.Portals(), func(p string) bool { return portal == iscsiPortalAddress(p) }) {
				return true
			}
		}
	}
	return false
}

func iscsiSessionPortal(value string) string {
	// Debian open-iscsi prints `host:port,tpgt`; TPGT is transport metadata.
	cut := strings.LastIndex(value, ",")
	if cut < 1 || !iscsiDecimal(value[cut+1:]) {
		return ""
	}
	value = value[:cut]
	colon := strings.LastIndex(value, ":")
	if colon < 1 || !iscsiPort(value[colon+1:]) {
		return ""
	}
	return value
}

func iscsiPort(value string) bool {
	if !iscsiDecimal(value) {
		return false
	}
	n, err := strconv.ParseUint(value, 10, 16)
	return err == nil && n > 0 && n <= 65535
}

func iscsiPortalAddress(value string) string {
	if !strings.Contains(value, ":") {
		return value + ":3260"
	}
	return value
}

func iscsiDecimal(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func iscsiNodePath(v *protocol.ISCSIStorageSource) string {
	portal := v.Portal
	if !strings.Contains(portal, ":") {
		portal += ",3260"
	} else {
		portal = strings.Replace(portal, ":", ",", 1)
	}
	// Debian open-iscsi writes the node record directly at <iqn>/<portal>, not the
	// older iface/default nesting. Keep the path derived solely from validated source fields.
	return filepath.Join(iscsiNodeRoot, v.TargetIQN, portal)
}

// Owner records must not sit in open-iscsi's node tree: Debian scans every sibling
// there as a node record. The state-root directory is private to the Core service.
func iscsiOwnerPath(ctx context.Context, v *protocol.ISCSIStorageSource) string {
	root, _ := ctx.Value(storageOwnerRootKey{}).(string)
	if root == "" {
		root = iscsiOwnerRoot
	}
	return iscsiOwnerFile(root, v.TargetIQN, v.Portal, canonicalWWID(v.WWID), fmt.Sprint(v.LUN))
}

func iscsiOwnerFile(root, target, portal, wwid, lun string) string {
	// The empty slot is part of the durable shared-LUN ownership key.
	sum := sha256.Sum256([]byte(target + "\x00" + portal + "\x00" + wwid + "\x00\x00" + lun))
	return filepath.Join(root, fmt.Sprintf("%x", sum[:]))
}

func iscsiOwnerRecord(v *protocol.ISCSIStorageSource) string {
	return "nex-iscsi-owner-v1\nwwid=" + canonicalWWID(v.WWID) + "\nuuid=\nlun=" + fmt.Sprint(v.LUN) + "\n"
}

func writeNexISCSIOwner(ctx context.Context, v *protocol.ISCSIStorageSource) error {
	path := iscsiOwnerPath(ctx, v)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return atomicWrite(path, []byte(iscsiOwnerRecord(v)))
}

func nexISCSIOwner(ctx context.Context, v *protocol.ISCSIStorageSource) bool {
	b, err := readSmall(iscsiOwnerPath(ctx, v), 1<<12)
	return err == nil && string(b) == iscsiOwnerRecord(v)
}

// nexISCSINodeOwned reports whether Core owns the node record: this LUN has an owner record, or another LUN of the same target
// and portal does. Clustered repositories on one SAN share a node and its session, and open-iscsi drops the node marker.
func nexISCSINodeOwned(ctx context.Context, v *protocol.ISCSIStorageSource) bool {
	return nexISCSIOwner(ctx, v) || iscsiOtherLUNOwner(ctx, v)
}

// iscsiOtherLUNOwner reports whether Core holds an owner record for another LUN of this target and portal.
func iscsiOtherLUNOwner(ctx context.Context, v *protocol.ISCSIStorageSource) bool {
	own := iscsiOwnerPath(ctx, v)
	root := filepath.Dir(own)
	entries, err := os.ReadDir(root)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		path := filepath.Join(root, entry.Name())
		b, err := readSmall(path, 1<<12)
		if err != nil || path == own {
			continue
		}
		fields := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
		if len(fields) != 4 || fields[0] != "nex-iscsi-owner-v1" {
			continue
		}
		wwid, okWWID := strings.CutPrefix(fields[1], "wwid=")
		lun, okLUN := strings.CutPrefix(fields[3], "lun=")
		if okWWID && fields[2] == "uuid=" && okLUN && iscsiOwnerFile(root, v.TargetIQN, v.Portal, wwid, lun) == path {
			return true
		}
	}
	return false
}

func removeNexISCSINode(ctx context.Context, v *protocol.ISCSIStorageSource) error {
	if !nexISCSINode(ctx, v) {
		return nil
	}
	return deleteISCSINode(ctx, v)
}

func deleteISCSINode(ctx context.Context, v *protocol.ISCSIStorageSource) error {
	_, err := nativeRun(ctx, "iscsiadm", "-m", "node", "-T", v.TargetIQN, "-p", v.Portal, "--op", "delete")
	if err != nil {
		return err
	}
	if err := os.Remove(iscsiOwnerPath(ctx, v)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// releaseISCSINode leaves the session and deletes the node record Core owns. Repeating it after it
// succeeded does nothing, because the owner record goes with the node.
func releaseISCSINode(ctx context.Context, v *protocol.ISCSIStorageSource) error {
	if !nexISCSINode(ctx, v) {
		return nil
	}
	if _, nodeErr := os.Stat(iscsiNodePath(v)); errors.Is(nodeErr, os.ErrNotExist) {
		// Crash replay after successful iscsiadm delete but before owner cleanup.
		if err := os.Remove(iscsiOwnerPath(ctx, v)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	} else if nodeErr != nil {
		return nodeErr
	}
	// Record ownership before iscsiadm rewrites the node body and drops the marker.
	if !nexISCSIOwner(ctx, v) {
		if err := writeNexISCSIOwner(ctx, v); err != nil {
			return err
		}
	}
	if _, err := nativeRun(ctx, "iscsiadm", "-m", "node", "-T", v.TargetIQN, "-p", v.Portal, "--op", "update", "-n", "node.startup", "-v", "manual"); err != nil {
		return err
	}
	active, err := iscsiSessionActive(ctx, v)
	if err != nil {
		return err
	}
	if active {
		if _, err = nativeRun(ctx, "iscsiadm", "-m", "node", "-T", v.TargetIQN, "-p", v.Portal, "--logout"); err != nil {
			return err
		}
	}
	return removeNexISCSINode(ctx, v)
}

func rollbackISCSI(ctx context.Context, s protocol.StorageRegistration, logout, removeNode bool) error {
	v := s.Source.ISCSI
	if v == nil {
		return nil
	}
	var errs []error
	if logout {
		if _, err := nativeRun(ctx, "iscsiadm", "-m", "node", "-T", v.TargetIQN, "-p", v.Portal, "--op", "update", "-n", "node.startup", "-v", "manual"); err != nil {
			errs = append(errs, err)
		}
		if _, err := nativeRun(ctx, "iscsiadm", "-m", "node", "-T", v.TargetIQN, "-p", v.Portal, "--logout"); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...) // retain node ownership until logout is proven
	}
	if removeNode {
		if err := deleteISCSINode(ctx, v); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// withISCSISession proves an abandoned initialization's LUN state, then releases its
// owned sessions and nodes. A failed pre-write proof keeps the sessions: the LUN may be in use.
// Ownership survives failed cleanup so retries can finish it.
func withISCSISession(ctx context.Context, s protocol.StorageRegistration, cleanupOnFailure bool, fn func() error) error {
	v, err := validISCSI(s)
	if err != nil {
		return err
	}
	paths := iscsiPaths(v)
	for _, path := range paths {
		active, queryErr := iscsiSessionActive(ctx, path)
		if queryErr != nil {
			return fmt.Errorf("query iSCSI session before login: %w", queryErr)
		}
		if !active {
			if err = loginInitializationPath(ctx, path); err != nil {
				break
			}
		}
	}
	if err == nil && v.Multipath() {
		_, err = attachISCSIMultipath(ctx, v)
	}
	if err == nil {
		err = fn()
	}
	if err != nil && !cleanupOnFailure {
		return err
	}
	cleanupCtx := storageCleanupContext(ctx)
	if !slices.ContainsFunc(paths, func(path *protocol.ISCSIStorageSource) bool { return nexISCSINode(ctx, path) }) {
		return err
	}
	if stopErr := stopSharedLVMLockspace(cleanupCtx, v.VolumeGroup); stopErr != nil {
		return errors.Join(err, fmt.Errorf("%w: leave initialization lockspace: %v", ErrStorageRollbackUncertain, stopErr))
	}
	if v.Multipath() {
		if detachErr := detachISCSIMultipath(cleanupCtx, v); detachErr != nil {
			return errors.Join(err, fmt.Errorf("%w: remove initialization multipath device: %v", ErrStorageRollbackUncertain, detachErr))
		}
	}
	for _, path := range paths {
		if cleanupErr := releaseInitializationPath(ctx, cleanupCtx, path); cleanupErr != nil {
			return errors.Join(err, cleanupErr)
		}
	}
	return err
}

// loginInitializationPath logs in to one portal for an abandoned initialization's proof, keeping
// ownership of a node it creates.
func loginInitializationPath(ctx context.Context, v *protocol.ISCSIStorageSource) error {
	change, err := configureISCSINode(ctx, v)
	if change.nodeCreated && !nexISCSIOwner(ctx, v) {
		if ownerErr := writeNexISCSIOwner(ctx, v); ownerErr != nil {
			return errors.Join(err, fmt.Errorf("%w: retain initialization node ownership: %v", ErrStorageRollbackUncertain, ownerErr))
		}
	}
	if err == nil {
		_, err = nativeRun(ctx, "iscsiadm", "-m", "node", "-T", v.TargetIQN, "-p", v.Portal, "--login")
	}
	return err
}

// releaseInitializationPath logs out of and deletes one portal's node an abandoned initialization
// owns, unless another repository of the target still uses it.
func releaseInitializationPath(ctx, cleanupCtx context.Context, v *protocol.ISCSIStorageSource) error {
	if !nexISCSINode(ctx, v) {
		return nil
	}
	if iscsiOtherLUNOwner(ctx, v) {
		if err := os.Remove(iscsiOwnerPath(ctx, v)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil // another repository still owns this target's session and node
	}
	active, err := iscsiSessionActive(cleanupCtx, v)
	if err != nil {
		return fmt.Errorf("%w: observe initialization session: %v", ErrStorageRollbackUncertain, err)
	}
	if active {
		if _, err := nativeRun(cleanupCtx, "iscsiadm", "-m", "node", "-T", v.TargetIQN, "-p", v.Portal, "--logout"); err != nil {
			return fmt.Errorf("%w: log out of initialization session: %v", ErrStorageRollbackUncertain, err)
		}
	}
	if _, err := os.Stat(iscsiNodePath(v)); errors.Is(err, os.ErrNotExist) {
		if err := os.Remove(iscsiOwnerPath(ctx, v)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if err != nil {
		return err
	} else if err := deleteISCSINode(cleanupCtx, v); err != nil {
		return fmt.Errorf("%w: delete initialization node: %v", ErrStorageRollbackUncertain, err)
	}
	return nil
}

func inspectISCSI(ctx context.Context, s protocol.StorageRegistration) (storageAccess, error) {
	if _, err := validISCSI(s); err != nil {
		return storageAccess{}, err
	}
	return inspectSharedLVM(ctx, s)
}

type iscsiPhysicalVolumeInfo struct {
	Path string
	WWID string
}

func iscsiHCTLMatches(hctl string, lun uint64) bool {
	parts := strings.Split(hctl, ":")
	if len(parts) != 4 {
		return false
	}
	var got uint64
	for _, r := range parts[3] {
		if r < '0' || r > '9' {
			return false
		}
		digit := uint64(r - '0')
		if got > (^uint64(0)-digit)/10 {
			return false
		}
		got = got*10 + digit
	}
	return got == lun
}

func detachISCSI(ctx context.Context, s protocol.StorageRegistration) error {
	v, err := validISCSI(s)
	if err != nil {
		return err
	}
	if err = stopSharedLVMLockspace(ctx, v.VolumeGroup); err != nil {
		return err
	}
	if v.Multipath() {
		if err = detachISCSIMultipath(ctx, v); err != nil {
			return err
		}
	}
	for _, path := range iscsiPaths(v) {
		if err = releaseISCSINode(ctx, path); err != nil {
			return err
		}
	}
	return nil
}

func nexISCSINode(ctx context.Context, v *protocol.ISCSIStorageSource) bool {
	if nexISCSIOwner(ctx, v) {
		return true
	}
	b, err := readSmall(iscsiNodePath(v), 1<<20)
	return err == nil && strings.Contains(string(b), nexISCSINodeMarker)
}
