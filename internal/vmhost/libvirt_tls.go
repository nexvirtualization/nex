// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// Live migration between cluster hosts runs over libvirt's own TLS transport: the source's
// libvirtd connects to the destination's on 16514, and QEMU streams the guest over TLS on
// libvirt's migration port range. Core installs the cluster-CA-issued identity at the paths
// libvirt and QEMU read by default, restricts both ports to the cluster's hosts, and turns
// the TLS listener on only once its certificates exist.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var (
	// libvirtTLSRoot is "/" on a host; tests point it at a scratch directory.
	libvirtTLSRoot = "/"
	// migrationFirewallRun feeds a ruleset to nft; tests replace it.
	migrationFirewallRun = runInput
	libvirtTLSHostID     = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// libvirtd's TLS port and libvirt's default QEMU migration port range (qemu.conf
// migration_port_min/max).
const migrationFirewallPorts = "{ 16514, 49152-49215 }"

// LibvirtTLS is the identity and allow-list Core wants on this host.
type LibvirtTLS struct {
	CAPEM, CertificatePEM, KeyPEM string
	// AllowedHostIDs are the certificate subjects (CN) libvirtd accepts as clients.
	AllowedHostIDs []string
	// PeerAddresses are the only sources that may reach libvirtd TLS and QEMU migration.
	PeerAddresses []netip.Addr
}

// EnsureLibvirtTLS installs the certificates, sets the TLS keys Core owns in libvirtd.conf
// and qemu.conf, applies the migration firewall and enables libvirtd-tls.socket for this boot
// only. libvirtd is restarted (running guests survive it) only when something it reads at
// start changed or the socket was not yet listening, and never while a guest is migrating; a
// libvirtd that is not running reads it all when it next starts.
func EnsureLibvirtTLS(ctx context.Context, want LibvirtTLS) error {
	allowed := make([]string, 0, len(want.AllowedHostIDs))
	for _, id := range want.AllowedHostIDs {
		if !libvirtTLSHostID.MatchString(id) {
			return fmt.Errorf("host ID %q cannot be a libvirt TLS subject", id)
		}
		allowed = append(allowed, `"CN=`+id+`"`)
	}
	sanlockRuntimeMu.Lock()
	defer sanlockRuntimeMu.Unlock()
	if err := writeLibvirtTLSFiles(ctx, want); err != nil {
		return err
	}
	// QEMU opens its credentials by path, so the parent directories must be traversable.
	qemuDir := filepath.Join(libvirtTLSRoot, "etc/pki/qemu")
	// Core's UMask=0077 makes the directories it creates 0700; add the read and search bits
	// (never removing any), which also repairs directories an earlier pass left private.
	for _, dir := range []string{filepath.Dir(qemuDir), qemuDir} {
		info, err := os.Stat(dir)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
		if perm := info.Mode().Perm(); perm&0055 != 0055 {
			if err := os.Chmod(dir, perm|0055); err != nil {
				return fmt.Errorf("let QEMU reach its migration credentials: %w", err)
			}
		}
	}
	if err := setLibvirtConfKeys(filepath.Join(libvirtTLSRoot, "etc/libvirt/libvirtd.conf"), [][2]string{
		{"tls_no_verify_certificate", "0"},
		{"tls_allowed_dn_list", "[" + strings.Join(allowed, ", ") + "]"},
	}); err != nil {
		return err
	}
	if err := setLibvirtConfKeys(filepath.Join(libvirtTLSRoot, "etc/libvirt/qemu.conf"), [][2]string{
		{"migrate_tls_x509_cert_dir", `"/etc/pki/qemu"`},
		{"migrate_tls_x509_verify", "1"},
	}); err != nil {
		return err
	}
	// The firewall is in place before the listener opens. It is applied on every pass:
	// nothing persists it across a reboot or an nftables reload, so neither is the listener.
	// After a boot the socket stays closed until a pass has installed the firewall again.
	if err := applyMigrationFirewall(ctx, want.PeerAddresses); err != nil {
		return err
	}
	// A running libvirtd only listens on the sockets it was started with, and systemd refuses to
	// start a socket of libvirtd while libvirtd runs. So libvirtd wants the socket for this boot,
	// and its owed restart opens the socket before libvirtd starts again. Adding the want reloads
	// the whole service manager, so a pass adds it only while it is missing.
	if _, inactive := nativeRun(ctx, "systemctl", "is-active", "--quiet", "libvirtd-tls.socket"); inactive != nil {
		if err := oweLibvirtRestart(); err != nil {
			return err
		}
	}
	if wants, err := nativeRun(ctx, "systemctl", "show", "--property=Wants", "--value", "libvirtd.service"); err != nil || !slices.Contains(strings.Fields(string(wants)), "libvirtd-tls.socket") {
		if out, err := nativeRun(ctx, "systemctl", "add-wants", "--runtime", "libvirtd.service", "libvirtd-tls.socket"); err != nil {
			return fmt.Errorf("enable libvirtd-tls.socket: %s", strings.TrimSpace(string(out)+" "+err.Error()))
		}
	}
	return restartLibvirtIfOwed(ctx)
}

// DisableLibvirtTLS closes the TLS listener and then removes the migration firewall. Files
// and configuration stay: without the socket nothing reads them.
func DisableLibvirtTLS(ctx context.Context) error {
	sanlockRuntimeMu.Lock()
	defer sanlockRuntimeMu.Unlock()
	if _, err := nativeRun(ctx, "systemctl", "is-active", "--quiet", "libvirtd-tls.socket"); err == nil {
		if err := oweLibvirtRestart(); err != nil {
			return err
		}
	}
	if out, err := nativeRun(ctx, "systemctl", "disable", "--runtime", "--now", "libvirtd-tls.socket"); err != nil {
		return fmt.Errorf("disable libvirtd-tls.socket: %s", strings.TrimSpace(string(out)+" "+err.Error()))
	}
	// libvirtd keeps a listening socket it was started with until it restarts, so the
	// firewall stays until it has.
	if err := restartLibvirtIfOwed(ctx); err != nil {
		return err
	}
	return applyMigrationFirewall(ctx, nil)
}

// oweLibvirtRestart records, before Core changes anything libvirtd reads at start, that libvirtd
// must restart to read it. The record outlives a failed or deferred restart and a Core restart,
// which would otherwise find the files already matching and skip the restart. It lives in /run:
// a reboot restarts libvirtd anyway.
func oweLibvirtRestart() error {
	if err := os.MkdirAll(filepath.Dir(libvirtRestartOwedPath), 0755); err != nil {
		return err
	}
	if err := AtomicWrite(libvirtRestartOwedPath, nil, 0600); err != nil {
		return fmt.Errorf("record the libvirtd restart: %w", err)
	}
	return nil
}

// restartLibvirtIfOwed restarts libvirtd when a restart is owed, unless a guest is migrating:
// a restart would abort the migration, so it waits for a later pass. Every change that needs
// libvirtd restarted goes through here. The record is cleared only once the restart succeeded.
func restartLibvirtIfOwed(ctx context.Context) error {
	if _, err := os.Stat(libvirtRestartOwedPath); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("read the owed libvirtd restart: %w", err)
	}
	vmID, err := libvirtMigrationInProgress(ctx)
	if err != nil {
		return fmt.Errorf("the restart of libvirtd for its changed configuration waits until migration state is known: %w", err)
	}
	if vmID != "" {
		return fmt.Errorf("the restart of libvirtd for its changed configuration waits while VM %s is migrating", vmID)
	}
	if out, err := nativeRun(ctx, "systemctl", "try-restart", "libvirtd.service"); err != nil {
		return fmt.Errorf("restart libvirtd for its changed configuration: %s", strings.TrimSpace(string(out)+" "+err.Error()))
	}
	if err := os.Remove(libvirtRestartOwedPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear the owed libvirtd restart: %w", err)
	}
	return nil
}

// libvirtMigrationInProgress names an active domain with an incoming or outgoing migration
// job, or "" when there is none. A failed domain listing leaves migration state unknown.
// The source reports its outgoing job; libvirt refuses job statistics on the destination
// of an incoming one, so an active domain whose job cannot be read counts as migrating.
func libvirtMigrationInProgress(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, virshTimeout("domjobinfo"))
	defer cancel()
	listed, err := nativeRun(ctx, "virsh", "--connect", "qemu:///system", "list", "--uuid")
	if err != nil {
		return "", fmt.Errorf("list active libvirt domains: %w", err)
	}
	for _, vmID := range strings.Fields(string(listed)) {
		info, err := nativeRun(ctx, "virsh", "--connect", "qemu:///system", "domjobinfo", vmID)
		if err != nil {
			return vmID, nil
		}
		for _, line := range strings.Split(string(info), "\n") {
			if key, value, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(key) == "Operation" && strings.Contains(strings.ToLower(value), "migration") {
				return vmID, nil
			}
		}
	}
	return "", nil
}

// writeLibvirtTLSFiles writes each certificate and key where libvirtd and QEMU look for
// them by default, replacing differing content and repairing modes and ownership every pass.
func writeLibvirtTLSFiles(ctx context.Context, want LibvirtTLS) error {
	if want.CAPEM == "" || want.CertificatePEM == "" || want.KeyPEM == "" {
		return errors.New("libvirt TLS identity is incomplete")
	}
	files := []struct {
		path, content string
		mode          os.FileMode
	}{
		{"etc/pki/CA/cacert.pem", want.CAPEM, 0644},
		{"etc/pki/libvirt/servercert.pem", want.CertificatePEM, 0644},
		{"etc/pki/libvirt/clientcert.pem", want.CertificatePEM, 0644},
		{"etc/pki/libvirt/private/serverkey.pem", want.KeyPEM, 0600},
		{"etc/pki/libvirt/private/clientkey.pem", want.KeyPEM, 0600},
		{"etc/pki/qemu/ca-cert.pem", want.CAPEM, 0644},
		{"etc/pki/qemu/server-cert.pem", want.CertificatePEM, 0644},
		{"etc/pki/qemu/client-cert.pem", want.CertificatePEM, 0644},
		{"etc/pki/qemu/server-key.pem", want.KeyPEM, 0600},
		{"etc/pki/qemu/client-key.pem", want.KeyPEM, 0600},
	}
	rootFiles := make([]string, 1, 9)
	rootFiles[0] = "root:root"
	qemuFiles := make([]string, 1, 3)
	qemuFiles[0] = "libvirt-qemu:root"
	for _, f := range files {
		path := filepath.Join(libvirtTLSRoot, f.path)
		if f.path == "etc/pki/qemu/server-key.pem" || f.path == "etc/pki/qemu/client-key.pem" {
			qemuFiles = append(qemuFiles, path)
		} else {
			rootFiles = append(rootFiles, path)
		}
		current, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read %s: %w", path, err)
		}
		if err == nil && string(current) == f.content {
			info, err := os.Stat(path)
			if err != nil {
				return fmt.Errorf("read permissions on %s: %w", path, err)
			}
			if info.Mode().Perm() != f.mode {
				if err := os.Chmod(path, f.mode); err != nil {
					return fmt.Errorf("set permissions on %s: %w", path, err)
				}
			}
			continue
		}
		dirMode := os.FileMode(0755)
		if filepath.Base(filepath.Dir(path)) == "private" {
			dirMode = 0700
		}
		if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
			return err
		}
		if err := oweLibvirtRestart(); err != nil {
			return err
		}
		if err := AtomicWrite(path, []byte(f.content), f.mode); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
	}
	for _, ownership := range [][]string{rootFiles, qemuFiles} {
		if out, err := nativeRun(ctx, "chown", ownership...); err != nil {
			return fmt.Errorf("set libvirt TLS credential ownership: %s", strings.TrimSpace(string(out)+" "+err.Error()))
		}
	}
	return nil
}

// setLibvirtConfKeys sets each key to its value in a libvirt configuration file, replacing
// every active assignment of it (a multi-line list included) and appending a missing one.
// Every other line stays as the package or operator left it, and an unchanged file is not
// written; a changed one leaves a libvirtd restart owed.
func setLibvirtConfKeys(path string, values [][2]string) error {
	current, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", path, err)
	}
	mode := os.FileMode(0644)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	var lines []string
	if len(current) != 0 {
		lines = strings.Split(strings.TrimSuffix(string(current), "\n"), "\n")
	}
	for _, kv := range values {
		assignment := regexp.MustCompile(`^\s*` + kv[0] + `\s*=`)
		want := kv[0] + " = " + kv[1]
		next, found, continuation := lines[:0:0], false, false
		for _, line := range lines {
			if continuation {
				continuation = !strings.Contains(line, "]")
				continue
			}
			if !assignment.MatchString(line) {
				next = append(next, line)
				continue
			}
			continuation = strings.Contains(line, "[") && !strings.Contains(line, "]")
			if !found {
				next, found = append(next, want), true
			}
		}
		if !found {
			next = append(next, want)
		}
		lines = next
	}
	next := strings.Join(lines, "\n") + "\n"
	if next == string(current) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if err := oweLibvirtRestart(); err != nil {
		return err
	}
	if err := AtomicWrite(path, []byte(next), mode); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// migrationFirewallRuleset replaces Core's table in one transaction: the empty table makes
// the delete valid when the table does not exist yet. With no peers it only removes it.
func migrationFirewallRuleset(peers []netip.Addr) string {
	ruleset := "table inet nex_migration {}\ndelete table inet nex_migration\n"
	if len(peers) == 0 {
		return ruleset
	}
	var v4, v6 []string
	for _, addr := range peers {
		if addr.Unmap().Is4() {
			v4 = append(v4, addr.Unmap().String())
		} else {
			v6 = append(v6, addr.String())
		}
	}
	ruleset += "table inet nex_migration {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n"
	// Replies to this host's own connections can arrive on a port in the migration range.
	ruleset += "\t\tct state established,related accept\n\t\tiifname \"lo\" accept\n"
	if len(v4) != 0 {
		ruleset += "\t\tip saddr { " + strings.Join(v4, ", ") + " } accept\n"
	}
	if len(v6) != 0 {
		ruleset += "\t\tip6 saddr { " + strings.Join(v6, ", ") + " } accept\n"
	}
	return ruleset + "\t\ttcp dport " + migrationFirewallPorts + " drop\n\t}\n}\n"
}

func applyMigrationFirewall(ctx context.Context, peers []netip.Addr) error {
	if out, err := migrationFirewallRun(ctx, []byte(migrationFirewallRuleset(peers)), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("apply the migration firewall: %s", strings.TrimSpace(string(out)+" "+err.Error()))
	}
	return nil
}
