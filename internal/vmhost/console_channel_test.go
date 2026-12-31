// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// consoleChannelVirsh fakes the libvirt of a host running vmID with QEMU 10's refusal to
// live-migrate a qemu-vdagent chardev. Files under the returned directory are its state:
// "state" (domstate; absent when missing), "plugged" (the live guest has the channel),
// "persistent" (the definition has it), "job" (domjobinfo) and "migrate_fail". "calls" logs
// each invocation without the --connect pair.
func consoleChannelVirsh(t *testing.T, vmID string) (string, func() []string) {
	t.Helper()
	s := t.TempDir()
	for name, content := range map[string]string{"state": "running\n", "plugged": "", "persistent": ""} {
		if err := os.WriteFile(filepath.Join(s, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fakeCommand(t, "virsh", `S=`+s+`
shift 2
printf '%s\n' "$*" >> $S/calls
chan='<channel type="qemu-vdagent"><source><clipboard copypaste="yes"/><mouse mode="server"/></source><target type="virtio" name="com.redhat.spice.0"/><address type="virtio-serial" controller="0" bus="0" port="2"/></channel>'
c=''
case "$1" in
list) [ -e $S/state ] && echo `+vmID+`; exit 0 ;;
snapshot-list) ;;
domstate) [ -e $S/state ] && { cat $S/state; exit 0; }; echo "error: failed to get domain '$2'" >&2; exit 1 ;;
domjobinfo) if [ -e $S/job ]; then cat $S/job; else echo "Job type:         None"; fi ;;
dumpxml) if [ "$3" = --inactive ]; then [ -e $S/persistent ] && c=$chan; else [ -e $S/plugged ] && c=$chan; fi
  echo "<domain><devices><channel type=\"unix\"><target type=\"virtio\" name=\"org.qemu.guest_agent.0\"/></channel>$c</devices></domain>" ;;
detach-device) [ "$4" = --live ] && grep -q 'type="qemu-vdagent"' "$3" || exit 3; rm -f $S/plugged ;;
attach-device) [ "$4" = --live ] && grep -q 'port="2"' "$3" || exit 3; touch $S/plugged ;;
migrate) if [ -e $S/plugged ]; then echo "error: Requested operation is not valid: cannot migrate domain: The vdagent chardev doesn't yet support migration" >&2; exit 1; fi
  [ -e $S/migrate_fail ] && { echo "error: target refused the incoming guest" >&2; exit 1; }
  rm -f $S/state ;;
*) exit 2 ;;
esac`)
	return s, func() []string {
		b, _ := os.ReadFile(filepath.Join(s, "calls"))
		var commands []string
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if fields := strings.Fields(line); len(fields) > 0 && (fields[0] == "detach-device" || fields[0] == "attach-device" || fields[0] == "migrate") {
				commands = append(commands, fields[0])
			}
		}
		return commands
	}
}

// QEMU refuses to live-migrate a guest with a qemu-vdagent chardev: the source
// unplugs the live console clipboard channel just before the migration, and the guest
// arrives without it; the persistent definition is not touched.
func TestMigrateVMLiveUnplugsTheConsoleChannelFirst(t *testing.T) {
	vmID := managedTestVM().ID
	s, effects := consoleChannelVirsh(t, vmID)
	if err := migrationEngine(t).MigrateVMLive(context.Background(), vmID, "qemu+tls://192.0.2.20/system", "tcp://192.0.2.20", []byte("<domain/>"), "", nil); err != nil {
		t.Fatalf("live migration of a guest with a console clipboard channel: %v", err)
	}
	if got := strings.Join(effects(), ","); got != "detach-device,migrate" {
		t.Fatalf("libvirt effects = %s, want detach-device,migrate", got)
	}
	if !exists(filepath.Join(s, "persistent")) {
		t.Fatal("the persistent definition lost its console clipboard channel")
	}
}

// A refused migration leaves the guest running here: its console channel is plugged back.
func TestMigrateVMLiveReplugsTheConsoleChannelWhenItFails(t *testing.T) {
	vmID := managedTestVM().ID
	s, effects := consoleChannelVirsh(t, vmID)
	if err := os.WriteFile(filepath.Join(s, "migrate_fail"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	err := migrationEngine(t).MigrateVMLive(context.Background(), vmID, "qemu+tls://192.0.2.20/system", "tcp://192.0.2.20", []byte("<domain/>"), "", nil)
	if err == nil || !strings.Contains(err.Error(), "target refused the incoming guest") {
		t.Fatalf("refused migration = %v", err)
	}
	if got := strings.Join(effects(), ","); got != "detach-device,migrate,attach-device" || !exists(filepath.Join(s, "plugged")) {
		t.Fatalf("libvirt effects = %s, plugged %v; want the channel back after the failure", got, exists(filepath.Join(s, "plugged")))
	}
}

// RestoreConsoleChannel plugs the persistent channel back only into a guest running here
// without it, and never while a migration job may still be running.
func TestMigrationConsoleChannelRestoreConverges(t *testing.T) {
	vmID := managedTestVM().ID
	for _, tc := range []struct {
		name       string
		arrange    func(s string)
		attach, ok bool
	}{
		{name: "unplugged", arrange: func(s string) { os.Remove(filepath.Join(s, "plugged")) }, attach: true, ok: true},
		{name: "already plugged", arrange: func(string) {}, ok: true},
		{name: "defined without it", arrange: func(s string) {
			os.Remove(filepath.Join(s, "plugged"))
			os.Remove(filepath.Join(s, "persistent"))
		}, ok: true},
		{name: "shut off", arrange: func(s string) {
			os.Remove(filepath.Join(s, "plugged"))
			os.WriteFile(filepath.Join(s, "state"), []byte("shut off\n"), 0600)
		}, ok: true},
		{name: "absent", arrange: func(s string) {
			os.Remove(filepath.Join(s, "plugged"))
			os.Remove(filepath.Join(s, "state"))
		}, ok: true},
		{name: "migration in flight", arrange: func(s string) {
			os.Remove(filepath.Join(s, "plugged"))
			os.WriteFile(filepath.Join(s, "job"), []byte("Job type:         Unbounded\nOperation:        Outgoing migration\n"), 0600)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, effects := consoleChannelVirsh(t, vmID)
			tc.arrange(s)
			err := migrationEngine(t).RestoreConsoleChannel(context.Background(), vmID)
			if (err == nil) != tc.ok {
				t.Fatalf("restore = %v, want ok %v", err, tc.ok)
			}
			if got := strings.Join(effects(), ","); (got == "attach-device") != tc.attach || (!tc.attach && got != "") {
				t.Fatalf("libvirt effects = %q, want attach %v", got, tc.attach)
			}
		})
	}
}

func TestWithoutConsoleChannelPreservesOtherTargetXML(t *testing.T) {
	for _, tc := range []struct {
		name, domain, want string
	}{
		{name: "no clipboard", domain: `<domain><devices><channel type="unix"/></devices></domain>`,
			want: `<domain><devices><channel type="unix"/></devices></domain>`},
		{name: "self closing", domain: `<domain><devices><channel type='qemu-vdagent'/><disk/></devices></domain>`,
			want: `<domain><devices><disk/></devices></domain>`},
		{name: "all clipboard channels", domain: `<domain><devices><channel type="qemu-vdagent"><source/></channel><interface/><channel type="qemu-vdagent"/></devices></domain>`,
			want: `<domain><devices><interface/></devices></domain>`},
		{name: "metadata untouched", domain: `<domain><metadata><channel type="qemu-vdagent"/></metadata><devices><channel type="qemu-vdagent"/></devices></domain>`,
			want: `<domain><metadata><channel type="qemu-vdagent"/></metadata><devices></devices></domain>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := withoutConsoleChannel([]byte(tc.domain))
			if err != nil || string(got) != tc.want {
				t.Fatalf("target live XML = %s, %v; want %s", got, err, tc.want)
			}
		})
	}
	for _, domain := range []string{`<domain><devices>`, `<domain><devices><channel type="qemu-vdagent"></devices></domain>`} {
		if _, err := withoutConsoleChannel([]byte(domain)); err == nil {
			t.Fatalf("invalid target XML accepted: %s", domain)
		}
	}
}

func TestConsoleSocketRequiresRunningLocalVNCSocket(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "vnc.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	fakeCommand(t, "virsh", `case "$3" in domstate) printf '%s\n' "$VMHOST_STATE";; dumpxml) printf '%s\n' "$VMHOST_XML";; *) exit 2;; esac`)
	id := "11111111-2222-4333-a444-555555555555"
	local := `<domain type='kvm'><name>g</name><uuid>` + id + `</uuid><devices><graphics type='vnc' autoport='no'><listen type='socket' socket='` + socket + `'/></graphics></devices></domain>`
	e := &Engine{config: Config{VirshURI: "test:///default"}}
	for _, tc := range []struct{ name, state, xml, want string }{
		{"running local socket", "running", local, ""},
		{"stopped", "shut off", local, "not running"},
		{"asleep", "pmsuspended", local, "asleep; use Start to wake it"},
		{"network display", "running", strings.Replace(local, "type='socket' socket='"+socket+"'", "type='address' address='0.0.0.0'", 1), "not a local VNC socket"},
		{"missing socket file", "running", strings.Replace(local, socket, socket+".gone", 1), "unavailable"},
		{"no display", "running", `<domain><devices/></domain>`, "no single console display"},
	} {
		t.Setenv("VMHOST_STATE", tc.state)
		t.Setenv("VMHOST_XML", tc.xml)
		got, err := e.ConsoleSocket(context.Background(), id)
		if tc.want == "" {
			if err != nil || got != socket {
				t.Fatalf("%s: %v %q", tc.name, err, got)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: expected %q, got %v (%q)", tc.name, tc.want, err, got)
		}
	}
	if _, err := e.ConsoleSocket(context.Background(), "../etc"); err == nil {
		t.Fatal("invalid ID accepted")
	}
}
