// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// A host name does not say which machine ran a VM or used a pool: a reinstalled host often takes
// its old name, and so may another machine. The machine identity below is of the hardware, so a new
// installation has the same one. A machine runs one installation at a time, so a record that names
// this machine names an installation that is gone.

// MachineIdentity is this machine's identity, or "" when its hardware does not give a unique one.
var MachineIdentity = sync.OnceValue(func() string { return machineIdentityUnder("/sys") })

// machineIdentityUnder is the digest of the board's UUID and the permanent addresses of the network
// ports: many boards share a placeholder UUID, so without a port address there is no identity.
func machineIdentityUnder(sys string) string {
	read := func(elem ...string) string {
		b, _ := os.ReadFile(filepath.Join(append([]string{sys}, elem...)...))
		return strings.ToLower(strings.TrimSpace(string(b)))
	}
	board := read("class/dmi/id/product_uuid")
	ports, _ := filepath.Glob(filepath.Join(sys, "class/net/*/device"))
	var addresses []string
	for _, device := range ports {
		port := filepath.Dir(device)
		name := filepath.Base(port)
		if _, err := os.Lstat(filepath.Join(device, "physfn")); err == nil {
			continue // A virtual function's address is not the hardware's.
		}
		address := read("class/net", name, "bonding_slave/perm_hwaddr")
		if address == "" && read("class/net", name, "addr_assign_type") == "0" {
			address = read("class/net", name, "address")
		}
		if address != "" && address != "00:00:00:00:00:00" {
			addresses = append(addresses, address)
		}
	}
	if board == "" || len(addresses) == 0 {
		return ""
	}
	slices.Sort(addresses)
	sum := sha256.Sum256([]byte(board + "\n" + strings.Join(addresses, "\n")))
	return hex.EncodeToString(sum[:16])
}

var (
	zdbHostID  = regexp.MustCompile(`^\s*hostid: ([0-9]+)$`)
	zdbComment = regexp.MustCompile(`^\s*comment: '([ -~]*)'$`)
	zfsHostID  = "/etc/hostid"
	// coreZFSComment is a comment zfsMachineComment wrote; any other is the operator's.
	coreZFSComment = regexp.MustCompile(`^nex [0-9a-f]{8} [0-9a-f]{19}$`)
)

// zfsMachineComment is the comment Core leaves on a pool: the ZFS host ID of the installation that
// has it imported, and the machine that installation runs on. A pool that cannot be imported yet
// shows only its configuration, so a recovery record inside it could not say this. The host ID ties
// the comment to the last import, which ZFS records itself: once another system imports the pool,
// the comment proves nothing. A comment holds at most 32 characters.
func zfsMachineComment(hostID uint32, machine string) string {
	return fmt.Sprintf("nex %08x %s", hostID, machine[:19])
}

// markZFSPoolMachine leaves this machine's comment on the pool holding root, unless an operator's
// own comment is there. Without it an import after a reinstall asks for a confirmation.
func markZFSPoolMachine(ctx context.Context, root string) {
	raw, err := os.ReadFile(zfsHostID)
	if err != nil || len(raw) != 4 || MachineIdentity() == "" {
		return
	}
	dataset, err := nativeRun(ctx, "zfs", "list", "-H", "-o", "name", root)
	if err != nil {
		return
	}
	pool, _, _ := strings.Cut(strings.TrimSpace(string(dataset)), "/")
	held, err := nativeRun(ctx, "zpool", "get", "-H", "-o", "value", "comment", pool)
	want, comment := zfsMachineComment(binary.LittleEndian.Uint32(raw), MachineIdentity()), strings.TrimSpace(string(held))
	if err != nil || comment == want || comment != "-" && comment != "" && !coreZFSComment.MatchString(comment) {
		return
	}
	_, _ = nativeRun(ctx, "zpool", "set", "comment="+want, pool)
}

// zfsPoolLastSystem is the host name the configuration of a pool that is not imported records, or
// "" when zdb cannot say, and whether the installation that imported it last ran on this machine.
func zfsPoolLastSystem(ctx context.Context, pool string) (hostname string, sameMachine bool) {
	ctx, cancel := context.WithTimeout(ctx, fileRecoveryTimeout)
	defer cancel()
	raw, err := nativeRun(ctx, "zdb", "-e", "-C", pool)
	if err != nil {
		return "", false
	}
	field := func(pattern *regexp.Regexp) string {
		for _, line := range strings.Split(string(raw), "\n") {
			if m := pattern.FindStringSubmatch(line); m != nil {
				return m[1]
			}
		}
		return ""
	}
	id, err := strconv.ParseUint(field(zdbHostID), 10, 32)
	return field(zdbHostname), err == nil && id != 0 && MachineIdentity() != "" && field(zdbComment) == zfsMachineComment(uint32(id), MachineIdentity())
}
