// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// The lease runtime is what makes the <lease> elements Core writes into a domain mean anything:
// wdmd and sanlock running, and libvirt's QEMU driver using its sanlock lock manager. Core turns
// it on from cluster state; the nex-cluster layer itself enables nothing. The stock wdmd unit loads
// the kernel's softdog when no watchdog answers, so a host without a hardware watchdog gets its
// device here, before lease selection can see one reported.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

var (
	// sanlockRuntimeRoot is "/" on a host; tests point it at a scratch directory.
	sanlockRuntimeRoot = "/"
	clusterLayerInfo   = filepath.Join(DefaultLayerConfig().LayerInfoDir, "nex-cluster.json")
	// libvirtRestartOwedPath records that libvirtd must restart to read configuration Core
	// changed; tests point it at a scratch file.
	libvirtRestartOwedPath = "/run/nex/libvirtd-restart-owed"
	sanlockRuntimeMu       sync.Mutex
)

// Core owns all of qemuSanlockConf and writes explicit per-VM leases.
// Keep disk leases optional so local-only VMs can start without one.
const qemuSanlockConf = `# Written by Nex Core for NFS disk leases; local changes are replaced.
auto_disk_leases = 0
require_lease_for_disks = 0
user = "sanlock"
group = "sanlock"
`

var qemuLockManagerLine = regexp.MustCompile(`^\s*lock_manager\s*=`)

// ClusterLayerMerged is whether the nex-cluster layer's files, and so its units, are on this host.
func ClusterLayerMerged() bool {
	_, err := os.Stat(clusterLayerInfo)
	return err == nil
}

// EnsureSanlockRuntime enables and starts wdmd and sanlock, then points libvirt's QEMU driver
// at the sanlock lock manager. libvirtd is restarted only when that configuration changed and
// only if it is running (running guests survive it), never while a guest is migrating; a
// libvirtd that is not running reads the configuration when it next starts. VMs already running
// keep running without a lock until their next start.
func EnsureSanlockRuntime(ctx context.Context) error {
	sanlockRuntimeMu.Lock()
	defer sanlockRuntimeMu.Unlock()
	// sanlock first: once libvirt uses the lock manager, every VM start registers with it.
	if err := enableUnitsNow(ctx, "wdmd.service", "sanlock.service"); err != nil {
		return fmt.Errorf("enable wdmd and sanlock: %w", err)
	}
	if err := writeLibvirtSanlockConfig(); err != nil {
		return err
	}
	return restartLibvirtIfOwed(ctx)
}

// enableUnitsNow enables and starts units unless every one already is enabled and running. The
// probe pass runs this every few seconds, and an enable reloads the whole service manager: even
// with --no-reload for a unit that also ships a SysV script, as wdmd and sanlock do, because
// systemctl hands that unit to update-rc.d, which reloads. is-enabled and is-active read state
// without reloading. Enablement is read with is-enabled, not `show UnitFileState`: systemd caches
// that property per loaded unit until a daemon-reload, so after `enable --no-reload` of a unit
// without a SysV script (lvmlockd) it keeps saying disabled and every pass would enable again.
func enableUnitsNow(ctx context.Context, units ...string) error {
	// Both verbs print one state per unit, in order, and exit non-zero when any is not ready, so
	// the output is read whatever the error.
	if systemctlAll(ctx, "is-enabled", "enabled", units) && systemctlAll(ctx, "is-active", "active", units) {
		return nil
	}
	if out, err := nativeRun(ctx, "systemctl", append([]string{"enable", "--now", "--no-reload"}, units...)...); err != nil {
		return errors.New(strings.TrimSpace(string(out) + " " + err.Error()))
	}
	return nil
}

// systemctlAll is whether `systemctl verb units...` printed want for every unit.
func systemctlAll(ctx context.Context, verb, want string, units []string) bool {
	out, _ := nativeRun(ctx, "systemctl", append([]string{verb}, units...)...)
	lines := strings.Fields(string(out))
	if len(lines) != len(units) {
		return false
	}
	for _, line := range lines {
		if line != want {
			return false
		}
	}
	return true
}

// writeLibvirtSanlockConfig sets only lock_manager in qemu.conf, leaving every other line as
// the package or operator left it, and writes qemu-sanlock.conf whole. It touches neither file
// when it already says what Core wants; a change leaves a libvirtd restart owed.
func writeLibvirtSanlockConfig() error {
	dir := filepath.Join(sanlockRuntimeRoot, "etc/libvirt")
	qemuPath := filepath.Join(dir, "qemu.conf")
	current, err := os.ReadFile(qemuPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", qemuPath, err)
	}
	mode := os.FileMode(0644)
	if info, err := os.Stat(qemuPath); err == nil {
		mode = info.Mode().Perm()
	}
	const want = `lock_manager = "sanlock"`
	var lines []string
	if len(current) != 0 {
		lines = strings.Split(strings.TrimSuffix(string(current), "\n"), "\n")
	}
	found := false
	for i, line := range lines {
		if qemuLockManagerLine.MatchString(line) {
			lines[i], found = want, true
		}
	}
	if !found {
		lines = append(lines, want)
	}
	if next := strings.Join(lines, "\n") + "\n"; next != string(current) {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		if err := oweLibvirtRestart(); err != nil {
			return err
		}
		if err := AtomicWrite(qemuPath, []byte(next), mode); err != nil {
			return fmt.Errorf("write %s: %w", qemuPath, err)
		}
	}
	sanlockPath := filepath.Join(dir, "qemu-sanlock.conf")
	if current, err := os.ReadFile(sanlockPath); err == nil && string(current) == qemuSanlockConf {
		return nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", sanlockPath, err)
	}
	if err := oweLibvirtRestart(); err != nil {
		return err
	}
	if err := AtomicWrite(sanlockPath, []byte(qemuSanlockConf), 0644); err != nil {
		return fmt.Errorf("write %s: %w", sanlockPath, err)
	}
	return nil
}
