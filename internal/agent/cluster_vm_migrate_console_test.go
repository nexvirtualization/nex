// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// inOrder checks call order and verifies that every unplugged console channel was restored.
func (f *fakeMigrateLibvirt) inOrder(t *testing.T, want ...string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	next := 0
	for _, c := range f.calls {
		if next < len(want) && c == want[next] {
			next++
		}
	}
	if next != len(want) || len(f.unplugged) != 0 {
		t.Fatalf("calls %v, unplugged %v; want in order %v and every console channel back", f.calls, f.unplugged, want)
	}
}

// QEMU cannot live-migrate the console clipboard channel: the source unplugs it
// just before the migration, and the host the guest runs on afterwards plugs it back through
// the move's activate step: the target after cutover, the source when the move is undone.
func TestClusterVMMigrateLiveReplugsTheConsoleChannel(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("live move = %+v", result)
	}
	l.libvirt.inOrder(t, "master-1:detach", "master-1:migrate", "member-1:attach")

	l = newMigrateLab(t, "master-1", "running")
	l.libvirt.onMigrate = func(string, string) {}
	l.libvirt.fail["master-1:migrate"] = errors.New("target refused the incoming guest")
	if result := l.move("move-1", "member-1"); result.Status != "failed" {
		t.Fatalf("failed live move = %+v", result)
	}
	l.libvirt.inOrder(t, "master-1:detach", "master-1:migrate", "master-1:attach")
}

// The native activate step plugs the console clipboard channel of the persistent definition
// back into the guest running here, for a VM on file storage (no LVM volumes to activate).
func TestClusterVMMigrateNativeActivateRestoresTheConsoleChannel(t *testing.T) {
	s := testStore(t)
	if err := os.MkdirAll(filepath.Join(s.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	log := filepath.Join(bin, "calls")
	script := `#!/bin/sh
shift 2
printf '%s\n' "$*" >> ` + log + `
chan='<channel type="qemu-vdagent"><source><clipboard copypaste="yes"/></source><target type="virtio" name="com.redhat.spice.0"/><address type="virtio-serial" controller="0" bus="0" port="2"/></channel>'
case "$1" in
list) echo ` + labVMA + ` ;;
domstate) echo running ;;
domjobinfo) echo "Job type:         None" ;;
dumpxml) c=''; [ "$3" = --inactive ] && c=$chan; echo "<domain><devices>$c</devices></domain>" ;;
attach-device) [ "$4" = --live ] && grep -q 'port="2"' "$3" || exit 3 ;;
*) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	spec := clusterVMTestSpec(labVMA, s.State.HostID)
	if err := (nativeClusterVMMigrate{}).activate(context.Background(), s, clusterVMMigrateStep{Step: "activate", OperationID: "move-1", VMID: labVMA, Spec: spec}); err != nil {
		t.Fatalf("activate: %v", err)
	}
	b, _ := os.ReadFile(log)
	if !strings.Contains(string(b), "attach-device "+labVMA+" ") {
		t.Fatalf("activate did not plug the console channel back; virsh calls:\n%s", b)
	}
}

// Release every volume group shared during live migration, including snapshot-only groups,
// before archiving the source journals. A group left active blocks exclusive activation on the target.
func TestClusterVMMigrateNativeReleaseFreesEveryVolumeGroupOfTheVMsHistory(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	const currentVG, pointVG = "nex_0123456789abcdef0123456789abcdef", "nex_fedcba9876543210fedcba9876543210"
	repository := func(id, vg string) protocol.StorageRegistration {
		return protocol.StorageRegistration{ID: id, ClusterID: "cluster-1", HostID: s.State.HostID, Name: id, Kind: protocol.StorageKindISCSI, Generation: 1, Path: "/dev/" + vg,
			Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-10.test:" + id, LUN: 1,
				WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: vg}}}
	}
	writeAppliedClusterStorage(t, s, repository("repo-current", currentVG))
	writeAppliedClusterStorage(t, s, repository("repo-point", pointVG))
	point := *clusterVMTestSpec(labVMA, s.State.HostID)
	point.Disks, point.Revision = []protocol.VMDisk{{StorageID: "repo-point", Name: "system", SizeGiB: 8, Bus: "virtio", BootOrder: 1}}, 0
	current := point
	current.Revision, current.StartAfterCreate = 1, false
	current.Disks = []protocol.VMDisk{{StorageID: "repo-current", Name: "system", SizeGiB: 8, Bus: "virtio", BootOrder: 1}}
	for op, spec := range map[string]protocol.VMCreateSpec{"create-1": point, "update-2": current} {
		journal, err := json.Marshal(map[string]any{
			"command": protocol.Command{OperationID: op, Kind: map[string]string{"create-1": "vm-create", "update-2": "vm-update"}[op], VM: &spec},
			"result":  protocol.Result{OperationID: op, Status: "succeeded"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, op+".json"), journal, 0600); err != nil {
			t.Fatal(err)
		}
	}
	bin := t.TempDir()
	log := filepath.Join(bin, "calls")
	t.Setenv("NEX_TEST_RELEASED", filepath.Join(bin, "released"))
	for name, script := range map[string]string{
		"virsh": `shift 2
case "$1" in
list) if [ ! -f "$NEX_TEST_RELEASED" ]; then echo '` + labVMA + `'; fi ;;
domstate)
  if [ -f "$NEX_TEST_RELEASED" ]; then echo 'error: failed to get domain' >&2; exit 1; fi
  echo 'shut off' ;;
checkpoint-list) printf '\n' ;;
undefine) touch "$NEX_TEST_RELEASED" ;;
esac
`,
		"lvs":      "echo '  nex-" + labVMA + "-disk0|1'\n",
		"lvchange": "echo \"lvchange $*\" >> " + log + "\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := (nativeClusterVMMigrate{}).release(context.Background(), s, clusterVMMigrateStep{Step: "release", OperationID: "move-1", VMID: labVMA, Live: true, Spec: &current}); err != nil {
		t.Fatalf("release: %v", err)
	}
	b, _ := os.ReadFile(log)
	if !strings.Contains(string(b), pointVG+"/nex-"+labVMA+"-disk0") || !strings.Contains(string(b), currentVG+"/nex-"+labVMA+"-disk0") {
		t.Fatalf("the release did not free every volume group of the VM's history:\n%s", b)
	}
}
