// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Core owns one qemu.conf key and all of qemu-sanlock.conf. Only a change
// or a failed restart warrants restarting libvirtd.
func TestEnsureSanlockRuntimeWritesOnceAndRestartsOnlyOnChange(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc/libvirt")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	original := "# stock comment\n#lock_manager = \"lockd\"\nuser = \"libvirt-qemu\"\nlock_manager = \"lockd\"\n"
	if err := os.WriteFile(filepath.Join(dir, "qemu.conf"), []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	oldRoot, oldRun := sanlockRuntimeRoot, nativeRun
	t.Cleanup(func() { sanlockRuntimeRoot, nativeRun = oldRoot, oldRun })
	sanlockRuntimeRoot = root
	isolateLibvirtRestart(t)
	var calls []string
	restartFails := false
	systemd := newFakeSystemd()
	nativeRun = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		call := name + " " + strings.Join(args, " ")
		calls = append(calls, call)
		if restartFails && strings.Contains(call, "try-restart") {
			return nil, errors.New("failed")
		}
		return systemd.run(ctx, name, args...)
	}
	isEnabled := "systemctl is-enabled wdmd.service sanlock.service"
	isActive := "systemctl is-active wdmd.service sanlock.service"
	enable := "systemctl enable --now --no-reload wdmd.service sanlock.service"
	// The restart first checks that no guest is migrating.
	migrations := "virsh --connect qemu:///system list --uuid"
	restart := "systemctl try-restart libvirtd.service"

	if err := EnsureSanlockRuntime(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(calls, []string{isEnabled, enable, migrations, restart}) {
		t.Fatalf("first pass ran %q", calls)
	}
	qemu, err := os.ReadFile(filepath.Join(dir, "qemu.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "# stock comment\n#lock_manager = \"lockd\"\nuser = \"libvirt-qemu\"\nlock_manager = \"sanlock\"\n"; string(qemu) != want {
		t.Fatalf("qemu.conf = %q, want %q", qemu, want)
	}
	if info, _ := os.Stat(filepath.Join(dir, "qemu.conf")); info.Mode().Perm() != 0600 {
		t.Fatalf("qemu.conf mode = %v, want the original 0600", info.Mode().Perm())
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "qemu-sanlock.conf")); string(b) != qemuSanlockConf ||
		!strings.Contains(string(b), "auto_disk_leases = 0\nrequire_lease_for_disks = 0\n") {
		t.Fatalf("qemu-sanlock.conf = %q", b)
	}

	calls = nil
	if err := EnsureSanlockRuntime(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(calls, []string{isEnabled, isActive}) {
		t.Fatalf("an unchanged configuration ran %q", calls)
	}

	// An operator edit to the owned file is put back, and a failed restart is retried on the
	// next pass even though the files then already match.
	if err := os.WriteFile(filepath.Join(dir, "qemu-sanlock.conf"), []byte("auto_disk_leases = 1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	calls, restartFails = nil, true
	if err := EnsureSanlockRuntime(context.Background()); err == nil {
		t.Fatal("a failed libvirtd restart was not reported")
	}
	calls, restartFails = nil, false
	if err := EnsureSanlockRuntime(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(calls, []string{isEnabled, isActive, migrations, restart}) {
		t.Fatalf("the failed restart was not retried: %q", calls)
	}
}

// The lock manager's libvirtd restart waits for a migration like a TLS one, and so does a
// restart TLS owes: the probe pass runs this on every lease host while a VM moves.
func TestEnsureSanlockRuntimeDefersTheRestartWhileAVMMigrates(t *testing.T) {
	setForTest(t, &sanlockRuntimeRoot, t.TempDir())
	isolateLibvirtRestart(t)
	var calls []string
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	})
	migrating := fakeLibvirtMigration(t, "destination")
	testOweLibvirtRestart(t)
	restart := "systemctl try-restart libvirtd.service"
	if err := EnsureSanlockRuntime(context.Background()); err == nil || !strings.Contains(err.Error(), testMigratingVM) || slices.Contains(calls, restart) {
		t.Fatalf("restart during a migration: err=%v calls=%q", err, calls)
	}
	*migrating, calls = false, nil
	if err := EnsureSanlockRuntime(context.Background()); err != nil || !slices.Contains(calls, restart) || testLibvirtRestartOwed(t) {
		t.Fatalf("deferred restart after the migration: err=%v calls=%q", err, calls)
	}
}

// systemdReloads is whether a systemctl call can make the service manager reload every unit:
// daemon-reload itself, and every unit-file verb. --no-reload does not make one safe: a unit that
// also ships a SysV script is handed to update-rc.d, which reloads anyway (see fakeSystemd).
func systemdReloads(call string) bool {
	fields := strings.Fields(call)
	if len(fields) < 2 || fields[0] != "systemctl" {
		return false
	}
	for _, field := range fields[1:] {
		if !strings.HasPrefix(field, "-") {
			return slices.Contains([]string{"daemon-reload", "enable", "disable", "reenable", "preset", "link", "mask", "unmask", "revert", "add-wants", "add-requires"}, field)
		}
	}
	return false
}

// fakeSystemd answers the lock runtime's systemctl calls the way a Debian host does. An enable
// starts its units and reloads the service manager unless given --no-reload, and reloads it even
// then for a unit that also ships a SysV script, as wdmd and sanlock do: systemctl hands that unit
// to update-rc.d, which runs daemon-reload itself. `show` reports UnitFileState from the state at
// the last reload (systemd caches it per loaded unit), while is-enabled reads the unit files.
type fakeSystemd struct {
	sysv, enabled, active map[string]bool
	loaded                map[string]bool
	reloads               []string
}

func newFakeSystemd() *fakeSystemd {
	return &fakeSystemd{sysv: map[string]bool{"wdmd.service": true, "sanlock.service": true}, enabled: map[string]bool{}, active: map[string]bool{}, loaded: map[string]bool{}}
}

func (f *fakeSystemd) reload() {
	f.loaded = maps.Clone(f.enabled)
}

func (f *fakeSystemd) run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name != "systemctl" || len(args) == 0 {
		return nil, nil
	}
	var units []string
	for _, arg := range args[1:] {
		if !strings.HasPrefix(arg, "-") {
			units = append(units, arg)
		}
	}
	switch args[0] {
	case "show":
		var out strings.Builder
		for _, unit := range units {
			state, active := "disabled", "inactive"
			if f.loaded[unit] {
				state = "enabled"
			}
			if f.active[unit] {
				active = "active"
			}
			fmt.Fprintf(&out, "ActiveState=%s\nUnitFileState=%s\n\n", active, state)
		}
		return []byte(out.String()), nil
	case "is-enabled", "is-active":
		var out strings.Builder
		var err error
		for _, unit := range units {
			state, ok := "disabled", f.enabled[unit]
			if args[0] == "is-active" {
				state, ok = "inactive", f.active[unit]
			}
			if ok {
				state = strings.TrimPrefix(args[0], "is-")
			} else {
				err = errors.New("exit status 1")
			}
			out.WriteString(state)
			out.WriteString("\n")
		}
		return []byte(out.String()), err
	case "enable":
		reload := !slices.Contains(args, "--no-reload")
		for _, unit := range units {
			f.enabled[unit], f.active[unit] = true, f.active[unit] || slices.Contains(args, "--now")
			reload = reload || f.sysv[unit]
		}
		if reload {
			f.reloads = append(f.reloads, "systemctl "+strings.Join(args, " "))
			f.reload()
		}
	case "daemon-reload":
		f.reloads = append(f.reloads, "systemctl daemon-reload")
		f.reload()
	}
	return nil, nil
}

// systemd caches `show UnitFileState` per loaded unit until a daemon-reload, so lvmlockd (no
// SysV script, so no reload on enable) keeps showing disabled after it is enabled. A steady pass
// must read is-enabled and not enable it again.
func TestLockRuntimeSteadyPassDoesNotReenableLvmlockd(t *testing.T) {
	systemd := newFakeSystemd()
	var calls []string
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return systemd.run(ctx, name, args...)
	})
	if err := enableUnitsNow(context.Background(), "lvmlockd.service"); err != nil {
		t.Fatal(err)
	}
	if shown, _ := systemd.run(context.Background(), "systemctl", "show", "--property=UnitFileState", "lvmlockd.service"); !strings.Contains(string(shown), "UnitFileState=disabled") {
		t.Fatalf("the fake no longer caches UnitFileState: %q", shown)
	}
	calls = nil
	for pass := range 3 {
		if err := enableUnitsNow(context.Background(), "lvmlockd.service"); err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "systemctl enable") }) {
			t.Fatalf("steady pass %d enabled lvmlockd again: %q", pass, calls)
		}
	}
}

// The probe pass runs the lock runtime every few seconds on a lease or shared LVM host. A pass
// whose units are already enabled and running must not reload the service manager, and a pass
// that finds one stopped starts it again.
func TestLockRuntimePassesDoNotReloadTheServiceManager(t *testing.T) {
	setForTest(t, &sanlockRuntimeRoot, t.TempDir())
	isolateLibvirtRestart(t)
	systemd := newFakeSystemd()
	setForTest(t, &nativeRun, systemd.run)
	if err := EnsureSharedLVMRuntime(context.Background(), 3); err != nil {
		t.Fatal(err)
	}
	for _, unit := range []string{"wdmd.service", "sanlock.service", "lvmlockd.service"} {
		if !systemd.enabled[unit] || !systemd.active[unit] {
			t.Fatalf("the first pass left %s disabled or stopped", unit)
		}
	}
	systemd.reloads = nil
	for pass := range 3 {
		if err := EnsureSharedLVMRuntime(context.Background(), 3); err != nil {
			t.Fatal(err)
		}
		if len(systemd.reloads) != 0 {
			t.Fatalf("steady pass %d reloaded the service manager: %q", pass, systemd.reloads)
		}
	}
	systemd.active["sanlock.service"] = false
	if err := EnsureSharedLVMRuntime(context.Background(), 3); err != nil || !systemd.active["sanlock.service"] {
		t.Fatalf("a pass did not start the stopped sanlock again: %v", err)
	}
}

// A host whose qemu.conf is missing gets one holding only the lock manager.
func TestEnsureSanlockRuntimeCreatesAMissingQemuConf(t *testing.T) {
	root := t.TempDir()
	oldRoot, oldRun := sanlockRuntimeRoot, nativeRun
	t.Cleanup(func() { sanlockRuntimeRoot, nativeRun = oldRoot, oldRun })
	sanlockRuntimeRoot = root
	isolateLibvirtRestart(t)
	nativeRun = func(context.Context, string, ...string) ([]byte, error) { return nil, nil }
	if err := EnsureSanlockRuntime(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "etc/libvirt/qemu.conf")); string(b) != "lock_manager = \"sanlock\"\n" {
		t.Fatalf("qemu.conf = %q", b)
	}
}
