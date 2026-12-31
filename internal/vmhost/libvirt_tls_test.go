// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// libvirtTLSHost fakes systemd as it treats libvirtd, which is always running here: a socket of
// libvirtd.service cannot start while the service runs ("Socket service libvirtd.service already
// active, refusing"), so the TLS socket opens only when a restart of libvirtd pulls it in.
type libvirtTLSHost struct {
	root      string
	calls     []string
	rulesets  []string
	tlsActive bool
	tlsWanted bool
}

func newLibvirtTLSHost(t *testing.T) *libvirtTLSHost {
	t.Helper()
	h := &libvirtTLSHost{root: t.TempDir()}
	oldRoot, oldRun, oldFirewall := libvirtTLSRoot, nativeRun, migrationFirewallRun
	t.Cleanup(func() {
		libvirtTLSRoot, nativeRun, migrationFirewallRun = oldRoot, oldRun, oldFirewall
	})
	libvirtTLSRoot = h.root
	isolateLibvirtRestart(t)
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		call := name + " " + strings.Join(args, " ")
		h.calls = append(h.calls, call)
		switch call {
		case "systemctl is-active --quiet libvirtd-tls.socket":
			if !h.tlsActive {
				return nil, errors.New("inactive")
			}
		case "systemctl enable --runtime --now libvirtd-tls.socket":
			return []byte("Job for libvirtd-tls.socket failed."), errors.New("exit status 1")
		case "systemctl add-wants --runtime libvirtd.service libvirtd-tls.socket":
			h.tlsWanted = true
		case "systemctl show --property=Wants --value libvirtd.service":
			if h.tlsWanted {
				return []byte("virtlogd.socket libvirtd-tls.socket libvirtd.socket\n"), nil
			}
			return []byte("virtlogd.socket libvirtd.socket\n"), nil
		case "systemctl try-restart libvirtd.service":
			h.tlsActive = h.tlsActive || h.tlsWanted
		case "systemctl disable --runtime --now libvirtd-tls.socket":
			h.tlsActive, h.tlsWanted = false, false
		}
		return nil, nil
	}
	migrationFirewallRun = func(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		h.calls = append(h.calls, name+" "+strings.Join(args, " "))
		h.rulesets = append(h.rulesets, string(stdin))
		return nil, nil
	}
	return h
}

func (h *libvirtTLSHost) write(t *testing.T, path, content string) {
	t.Helper()
	path = filepath.Join(h.root, path)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0640); err != nil {
		t.Fatal(err)
	}
}

func (h *libvirtTLSHost) read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(h.root, path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (h *libvirtTLSHost) restarts() int {
	n := 0
	for _, call := range h.calls {
		if call == "systemctl try-restart libvirtd.service" {
			n++
		}
	}
	return n
}

func TestLibvirtTLSInstallsIdentityAndOwnedKeysOnly(t *testing.T) {
	h := newLibvirtTLSHost(t)
	h.write(t, "etc/libvirt/libvirtd.conf", "# operator note\nlog_level = 3\ntls_allowed_dn_list = [\"CN=old\",\n  \"CN=older\"]\n#tls_no_verify_certificate = 1\nmax_clients = 50\n")
	h.write(t, "etc/libvirt/qemu.conf", "lock_manager = \"sanlock\"\n#migrate_tls_x509_verify = 0\nmigrate_tls_x509_verify = 0\n")
	want := LibvirtTLS{CAPEM: "ca\n", CertificatePEM: "cert\n", KeyPEM: "key\n", AllowedHostIDs: []string{"host-a", "host-b"},
		PeerAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")}}
	if err := EnsureLibvirtTLS(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{
		"etc/pki/CA/cacert.pem": "ca\n", "etc/pki/libvirt/servercert.pem": "cert\n", "etc/pki/libvirt/clientcert.pem": "cert\n",
		"etc/pki/libvirt/private/serverkey.pem": "key\n", "etc/pki/libvirt/private/clientkey.pem": "key\n",
		"etc/pki/qemu/ca-cert.pem": "ca\n", "etc/pki/qemu/server-cert.pem": "cert\n", "etc/pki/qemu/client-cert.pem": "cert\n",
		"etc/pki/qemu/server-key.pem": "key\n", "etc/pki/qemu/client-key.pem": "key\n",
	} {
		if got := h.read(t, path); got != content {
			t.Fatalf("%s = %q", path, got)
		}
		if strings.Contains(path, "key") {
			if info, _ := os.Stat(filepath.Join(h.root, path)); info.Mode().Perm() != 0600 {
				t.Fatalf("%s mode %v", path, info.Mode().Perm())
			}
		}
	}
	if got := h.read(t, "etc/libvirt/libvirtd.conf"); got != "# operator note\nlog_level = 3\ntls_allowed_dn_list = [\"CN=host-a\", \"CN=host-b\"]\n#tls_no_verify_certificate = 1\nmax_clients = 50\ntls_no_verify_certificate = 0\n" {
		t.Fatalf("libvirtd.conf:\n%s", got)
	}
	if got := h.read(t, "etc/libvirt/qemu.conf"); got != "lock_manager = \"sanlock\"\n#migrate_tls_x509_verify = 0\nmigrate_tls_x509_verify = 1\nmigrate_tls_x509_cert_dir = \"/etc/pki/qemu\"\n" {
		t.Fatalf("qemu.conf:\n%s", got)
	}
	if info, _ := os.Stat(filepath.Join(h.root, "etc/libvirt/qemu.conf")); info.Mode().Perm() != 0640 {
		t.Fatalf("qemu.conf mode changed to %v", info.Mode().Perm())
	}
	firewall := slices.Index(h.calls, "nft -f -")
	wanted := slices.Index(h.calls, "systemctl add-wants --runtime libvirtd.service libvirtd-tls.socket")
	if !slices.Contains(h.calls, "chown libvirt-qemu:root "+filepath.Join(h.root, "etc/pki/qemu/server-key.pem")+" "+filepath.Join(h.root, "etc/pki/qemu/client-key.pem")) ||
		firewall < 0 || wanted < firewall || h.restarts() != 1 || !h.tlsActive {
		t.Fatalf("host calls %q", h.calls)
	}

	// Nothing changed: the firewall is re-applied, libvirtd is left alone, and so is systemd, whose
	// every unit-file verb reloads the whole service manager.
	h.calls = nil
	if err := EnsureLibvirtTLS(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	if h.restarts() != 0 || !slices.Contains(h.calls, "nft -f -") || slices.ContainsFunc(h.calls, systemdReloads) {
		t.Fatalf("unchanged pass calls %q", h.calls)
	}

	// A membership change re-renders the allow-list and restarts libvirtd to read it.
	want.AllowedHostIDs = []string{"host-a"}
	h.calls = nil
	if err := EnsureLibvirtTLS(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.read(t, "etc/libvirt/libvirtd.conf"), "tls_allowed_dn_list = [\"CN=host-a\"]\n") || h.restarts() != 1 {
		t.Fatalf("membership change: calls %q", h.calls)
	}

	want.AllowedHostIDs = []string{"CN=*"}
	if err := EnsureLibvirtTLS(context.Background(), want); err == nil {
		t.Fatal("a pattern was accepted as a host ID")
	}
}

func TestLibvirtTLSRetriesAFailedRestart(t *testing.T) {
	h := newLibvirtTLSHost(t)
	fake := nativeRun
	failRestart := true
	nativeRun = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		out, err := fake(ctx, name, args...)
		if failRestart && strings.Join(args, " ") == "try-restart libvirtd.service" {
			return nil, errors.New("busy")
		}
		return out, err
	}
	want := LibvirtTLS{CAPEM: "ca\n", CertificatePEM: "cert\n", KeyPEM: "key\n", AllowedHostIDs: []string{"host-a", "host-b"}}
	if err := EnsureLibvirtTLS(context.Background(), want); err == nil {
		t.Fatal("failed restart was not reported")
	}
	failRestart, h.calls = false, nil
	if err := EnsureLibvirtTLS(context.Background(), want); err != nil || h.restarts() != 1 {
		t.Fatalf("restart was not retried: err=%v calls=%q", err, h.calls)
	}
}

func TestLibvirtTLSFirewallAdmitsOnlyClusterAddresses(t *testing.T) {
	got := migrationFirewallRuleset([]netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("::ffff:198.51.100.7"), netip.MustParseAddr("2001:db8::10")})
	want := "table inet nex_migration {}\ndelete table inet nex_migration\n" +
		"table inet nex_migration {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n" +
		"\t\tct state established,related accept\n\t\tiifname \"lo\" accept\n" +
		"\t\tip saddr { 192.0.2.10, 198.51.100.7 } accept\n" +
		"\t\tip6 saddr { 2001:db8::10 } accept\n" +
		"\t\ttcp dport { 16514, 49152-49215 } drop\n\t}\n}\n"
	if got != want {
		t.Fatalf("ruleset:\n%s", got)
	}
	if got := migrationFirewallRuleset(nil); got != "table inet nex_migration {}\ndelete table inet nex_migration\n" {
		t.Fatalf("removal ruleset:\n%s", got)
	}
}

func TestLibvirtTLSDisableClosesListenerBeforeFirewall(t *testing.T) {
	h := newLibvirtTLSHost(t)
	h.tlsActive = true
	if err := DisableLibvirtTLS(context.Background()); err != nil {
		t.Fatal(err)
	}
	disable := slices.Index(h.calls, "systemctl disable --runtime --now libvirtd-tls.socket")
	restart := slices.Index(h.calls, "systemctl try-restart libvirtd.service")
	firewall := slices.Index(h.calls, "nft -f -")
	if disable < 0 || restart < disable || firewall < restart || h.rulesets[0] != migrationFirewallRuleset(nil) {
		t.Fatalf("disable calls %q", h.calls)
	}
	h.calls = nil
	if err := DisableLibvirtTLS(context.Background()); err != nil || h.restarts() != 0 {
		t.Fatalf("already-closed listener restarted libvirtd: err=%v calls=%q", err, h.calls)
	}
}

// The listener is enabled for this boot only: a persistent enablement would open it at the next
// boot before any pass has installed the firewall, which only lives in the running kernel.
func TestLibvirtTLSEnablesTheListenerForThisBootOnly(t *testing.T) {
	h := newLibvirtTLSHost(t)
	if err := EnsureLibvirtTLS(context.Background(), LibvirtTLS{CAPEM: "ca\n", CertificatePEM: "cert\n", KeyPEM: "key\n", AllowedHostIDs: []string{"host-a"}}); err != nil {
		t.Fatal(err)
	}
	if err := DisableLibvirtTLS(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, call := range h.calls {
		if strings.HasPrefix(call, "systemctl enable") || strings.HasPrefix(call, "systemctl disable") || strings.HasPrefix(call, "systemctl add-wants") {
			if !strings.Contains(call, " --runtime ") {
				t.Fatalf("persistent unit change %q", call)
			}
		}
	}
	if !slices.Contains(h.calls, "systemctl add-wants --runtime libvirtd.service libvirtd-tls.socket") || !slices.Contains(h.calls, "systemctl disable --runtime --now libvirtd-tls.socket") {
		t.Fatalf("calls %q", h.calls)
	}
}

// QEMU runs as libvirt-qemu and opens its migration credentials under /etc/pki/qemu itself
// ("Unable to access credentials /etc/pki/qemu/ca-cert.pem: Permission denied"). Core creates
// those directories under the agent's UMask=0077, so a pass leaves them traversable, and it
// repairs the 0700 directories an earlier pass left, whose files already match.
func TestLibvirtTLSKeepsQEMUCredentialDirectoryTraversable(t *testing.T) {
	h := newLibvirtTLSHost(t)
	want := LibvirtTLS{CAPEM: "ca\n", CertificatePEM: "cert\n", KeyPEM: "key\n", AllowedHostIDs: []string{"host-a"}}
	if err := EnsureLibvirtTLS(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"etc/pki", "etc/pki/qemu"} {
		if err := os.Chmod(filepath.Join(h.root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := EnsureLibvirtTLS(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"etc/pki", "etc/pki/qemu"} {
		info, err := os.Stat(filepath.Join(h.root, dir))
		if err != nil || info.Mode().Perm()&0055 != 0055 {
			t.Fatalf("%s = %v, %v", dir, info, err)
		}
	}
	if info, err := os.Stat(filepath.Join(h.root, "etc/pki/libvirt/private")); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("private = %v, %v", info, err)
	}
}

// A restart of libvirtd aborts a migration in flight on this host, incoming or outgoing; the
// change it would load waits until the migration is over. The source reports its outgoing job;
// the destination refuses job statistics during an incoming one, which counts as migrating. The
// owed restart is recorded on disk, so a Core restart in between does not drop it.
func TestLibvirtTLSDefersTheRestartWhileAVMMigrates(t *testing.T) {
	for _, side := range []string{"source", "destination"} {
		t.Run(side, func(t *testing.T) {
			h := newLibvirtTLSHost(t)
			migrating := fakeLibvirtMigration(t, side)
			want := LibvirtTLS{CAPEM: "ca\n", CertificatePEM: "cert\n", KeyPEM: "key\n", AllowedHostIDs: []string{"host-a", "host-b"}}
			if err := EnsureLibvirtTLS(context.Background(), want); err == nil || !strings.Contains(err.Error(), testMigratingVM) || h.restarts() != 0 {
				t.Fatalf("restart during a migration: err=%v calls=%q", err, h.calls)
			}
			if !testLibvirtRestartOwed(t) {
				t.Fatal("the deferred restart is not recorded")
			}
			*migrating, h.calls = false, nil
			if err := EnsureLibvirtTLS(context.Background(), want); err != nil || h.restarts() != 1 || testLibvirtRestartOwed(t) {
				t.Fatalf("deferred restart after the migration: err=%v calls=%q", err, h.calls)
			}
		})
	}
}

// A listener closed while a guest migrates keeps the firewall until libvirtd, which still holds
// the listening socket, has restarted. The next pass, after a Core restart too, restarts it first
// even though the socket is already closed.
func TestLibvirtTLSDisableKeepsTheFirewallUntilTheDeferredRestart(t *testing.T) {
	h := newLibvirtTLSHost(t)
	h.tlsActive = true
	migrating := fakeLibvirtMigration(t, "source")
	if err := DisableLibvirtTLS(context.Background()); err == nil || h.restarts() != 0 || slices.Contains(h.calls, "nft -f -") {
		t.Fatalf("disable during a migration: err=%v calls=%q", err, h.calls)
	}
	if !testLibvirtRestartOwed(t) {
		t.Fatal("the deferred restart is not recorded")
	}
	*migrating, h.calls = false, nil
	if err := DisableLibvirtTLS(context.Background()); err != nil || h.restarts() != 1 ||
		slices.Index(h.calls, "nft -f -") < slices.Index(h.calls, "systemctl try-restart libvirtd.service") {
		t.Fatalf("disable after the migration: err=%v calls=%q", err, h.calls)
	}
}

const testMigratingVM = "0f6d3a4e-2b1c-4d5e-8f90-123456789abc"

// fakeLibvirtMigration lists one running VM with a migration job until the returned flag is
// cleared. As in libvirt, the source reports its outgoing job and the destination refuses job
// statistics while the migration comes in.
func fakeLibvirtMigration(t *testing.T, side string) *bool {
	t.Helper()
	migrating := true
	fake := nativeRun
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		switch strings.Join(append([]string{name}, args...), " ") {
		case "virsh --connect qemu:///system list --uuid":
			return []byte(testMigratingVM + "\n"), nil
		case "virsh --connect qemu:///system domjobinfo " + testMigratingVM:
			switch {
			case !migrating:
				return []byte("Job type:         None\n"), nil
			case side == "source":
				return []byte("Job type:         Unbounded\nOperation:        Outgoing migration\n"), nil
			}
			return []byte("error: Operation not supported: migration statistics are available only on the source host\n"), errors.New("exit status 1")
		}
		return fake(ctx, name, args...)
	})
	return &migrating
}

// isolateLibvirtRestart points the owed-restart record at a scratch file.
func isolateLibvirtRestart(t *testing.T) {
	setForTest(t, &libvirtRestartOwedPath, filepath.Join(t.TempDir(), "libvirtd-restart-owed"))
}

func testOweLibvirtRestart(t *testing.T) {
	t.Helper()
	if err := oweLibvirtRestart(); err != nil {
		t.Fatal(err)
	}
}

func testLibvirtRestartOwed(t *testing.T) bool {
	t.Helper()
	_, err := os.Stat(libvirtRestartOwedPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

func TestLibvirtTLSDefersRestartWhenDomainObservationFails(t *testing.T) {
	for _, disable := range []bool{false, true} {
		name := "ensure"
		if disable {
			name = "disable"
		}
		t.Run(name, func(t *testing.T) {
			h := newLibvirtTLSHost(t)
			h.tlsActive = true
			fake := nativeRun
			unknown := true
			setForTest(t, &nativeRun, func(ctx context.Context, command string, args ...string) ([]byte, error) {
				if unknown && command == "virsh" && slices.Equal(args, []string{"--connect", "qemu:///system", "list", "--uuid"}) {
					return nil, errors.New("libvirt connection lost")
				}
				return fake(ctx, command, args...)
			})
			reconcile := func() error {
				if disable {
					return DisableLibvirtTLS(context.Background())
				}
				return EnsureLibvirtTLS(context.Background(), LibvirtTLS{CAPEM: "ca", CertificatePEM: "cert", KeyPEM: "key"})
			}
			if err := reconcile(); err == nil || !strings.Contains(err.Error(), "migration state is known") {
				t.Fatalf("unknown migration state = %v", err)
			}
			if h.restarts() != 0 || !testLibvirtRestartOwed(t) {
				t.Fatalf("unknown state lost the owed restart or restarted libvirtd: %q", h.calls)
			}
			if disable && slices.Contains(h.calls, "nft -f -") {
				t.Fatal("firewall removed before libvirtd could safely restart")
			}
			unknown, h.calls = false, nil
			if err := reconcile(); err != nil || h.restarts() != 1 || testLibvirtRestartOwed(t) {
				t.Fatalf("recovered domain observation: err=%v calls=%q", err, h.calls)
			}
		})
	}
}

func TestLibvirtTLSRepairsModesWithoutRewritingMatchingContents(t *testing.T) {
	h := newLibvirtTLSHost(t)
	want := LibvirtTLS{CAPEM: "ca", CertificatePEM: "cert", KeyPEM: "key"}
	if err := EnsureLibvirtTLS(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	modes := map[string]os.FileMode{
		"etc/pki/CA/cacert.pem":          0644,
		"etc/pki/libvirt/servercert.pem": 0644, "etc/pki/libvirt/clientcert.pem": 0644,
		"etc/pki/libvirt/private/serverkey.pem": 0600, "etc/pki/libvirt/private/clientkey.pem": 0600,
		"etc/pki/qemu/ca-cert.pem":     0644,
		"etc/pki/qemu/server-cert.pem": 0644, "etc/pki/qemu/client-cert.pem": 0644,
		"etc/pki/qemu/server-key.pem": 0600, "etc/pki/qemu/client-key.pem": 0600,
	}
	before := make(map[string]os.FileInfo)
	for path := range modes {
		full := filepath.Join(h.root, path)
		if err := os.Chmod(full, 0666); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(full)
		if err != nil {
			t.Fatal(err)
		}
		before[path] = info
	}
	h.calls = nil
	if err := EnsureLibvirtTLS(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	for path, mode := range modes {
		info, err := os.Stat(filepath.Join(h.root, path))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != mode || !os.SameFile(before[path], info) || !info.ModTime().Equal(before[path].ModTime()) {
			t.Fatalf("%s was not repaired in place: mode=%v", path, info.Mode())
		}
	}
	if h.restarts() != 0 || testLibvirtRestartOwed(t) {
		t.Fatal("metadata-only repair unnecessarily restarted libvirtd")
	}
}

func TestLibvirtTLSRepairsMatchingCredentialOwnership(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing file ownership requires root")
	}
	h := newLibvirtTLSHost(t)
	// Model libvirt-qemu as a distinct local UID without requiring the system account.
	const qemuUID = 65534
	fake := nativeRun
	setForTest(t, &nativeRun, func(ctx context.Context, command string, args ...string) ([]byte, error) {
		if command == "chown" && len(args) > 0 {
			uid := 0
			if args[0] == "libvirt-qemu:root" {
				uid = qemuUID
			}
			for _, path := range args[1:] {
				if err := os.Chown(path, uid, 0); err != nil {
					return nil, err
				}
			}
		}
		return fake(ctx, command, args...)
	})
	want := LibvirtTLS{CAPEM: "ca", CertificatePEM: "cert", KeyPEM: "key"}
	if err := EnsureLibvirtTLS(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"server-key.pem", "client-key.pem"} {
		if err := os.Chown(filepath.Join(h.root, "etc/pki/qemu", key), 0, qemuUID); err != nil {
			t.Fatal(err)
		}
	}
	rootOwned := filepath.Join(h.root, "etc/pki/libvirt/private/serverkey.pem")
	if err := os.Chown(rootOwned, qemuUID, qemuUID); err != nil {
		t.Fatal(err)
	}
	h.calls = nil
	if err := EnsureLibvirtTLS(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"server-key.pem", "client-key.pem"} {
		info, err := os.Stat(filepath.Join(h.root, "etc/pki/qemu", key))
		if err != nil {
			t.Fatal(err)
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != qemuUID || stat.Gid != 0 {
			t.Fatalf("%s ownership was not repaired: %#v", key, info.Sys())
		}
	}
	info, err := os.Stat(rootOwned)
	if err != nil {
		t.Fatal(err)
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != 0 || stat.Gid != 0 {
		t.Fatalf("libvirt key ownership was not repaired: %#v", info.Sys())
	}
	if h.restarts() != 0 || testLibvirtRestartOwed(t) {
		t.Fatal("ownership-only repair unnecessarily restarted libvirtd")
	}
}
