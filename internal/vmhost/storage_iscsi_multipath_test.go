// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const (
	mpTarget = "iqn.2003-01.org.linux-iscsi.san.x8664:sn.0123456789ab"
	mpWWID   = "6001405a1b2c3d4e5f60718293a4b5c6"   // the registration's LUN WWID
	mpWWN    = "0x6001405a1b2c3d4e5f60718293a4b5c6" // lsblk 2.41 WWN column
	mpSerial = "36001405a1b2c3d4e5f60718293a4b5c6"  // udev ID_SERIAL, multipath's WWID
	mpMap    = "/dev/mapper/" + mpSerial
)

var mpPortals = []string{"192.0.2.10:3260", "198.51.100.10:3260"}

func multipathTestRegistration() protocol.StorageRegistration {
	s := initializationTestRegistration()
	s.Source.ISCSI = &protocol.ISCSIStorageSource{Portal: mpPortals[0], AdditionalPortals: mpPortals[1:], TargetIQN: mpTarget, LUN: 1,
		WWID: mpWWID, Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: testVolumeGroup}
	return s
}

func exitError(t *testing.T, code int) error {
	t.Helper()
	err := exec.Command("sh", "-c", fmt.Sprintf("exit %d", code)).Run()
	if err == nil {
		t.Fatalf("expected exit %d", code)
	}
	return err
}

// multipathHost fakes a Debian trixie host with open-iscsi, multipath-tools 0.11 and lvmlockd.
type multipathHost struct {
	t           *testing.T
	sessions    map[string]bool // portal -> logged in
	unreachable map[string]bool
	serials     map[string]string // path disk -> ID_SERIAL
	mapped      bool
	flushBusy   bool
	lockspace   string
	calls       []string
}

func newMultipathHost(t *testing.T) *multipathHost {
	setForTest(t, &iscsiNodeRoot, t.TempDir())
	setForTest(t, &iscsiOwnerRoot, t.TempDir())
	setForTest(t, &sanlockRuntimeRoot, t.TempDir())
	setForTest(t, &multipathMapRoot, t.TempDir())
	isolateLibvirtRestart(t)
	h := &multipathHost{t: t, sessions: map[string]bool{}, unreachable: map[string]bool{},
		serials: map[string]string{"/dev/sdb": mpSerial, "/dev/sdc": mpSerial}}
	setForTest(t, &nativeRun, h.run)
	return h
}

func (h *multipathHost) disk(portal string) (dev, hctl string) {
	i := slices.Index(mpPortals, portal)
	return "sd" + string(rune('b'+i)), fmt.Sprintf("%d:0:0:1", 3+i)
}

// session prints `iscsiadm -m session -P 1|3`: open-iscsi prints the target once, then each
// portal's session under it.
func (h *multipathHost) session(level string) []byte {
	out := "Target: " + mpTarget + " (non-flash)\n"
	n := 0
	for i, portal := range mpPortals {
		if !h.sessions[portal] {
			continue
		}
		n++
		out += "\tCurrent Portal: " + portal + ",1\n\tPersistent Portal: " + portal + ",1\n" +
			"\t\t**********\n\t\tInterface:\n\t\t**********\n\t\tIface Name: default\n\t\tIface Transport: tcp\n" +
			"\t\tIface Initiatorname: iqn.1993-08.org.debian:01:0123456789ab\n\t\tIface IPaddress: 192.0.2.50\n" +
			fmt.Sprintf("\t\tSID: %d\n", i+1) +
			"\t\tiSCSI Connection State: LOGGED IN\n\t\tiSCSI Session State: LOGGED_IN\n\t\tInternal iscsid Session State: NO CHANGE\n"
		if level == "3" {
			dev, _ := h.disk(portal)
			out += "\t\t*********\n\t\tTimeouts:\n\t\t*********\n\t\tRecovery Timeout: 5\n" +
				"\t\t************************\n\t\tAttached SCSI devices:\n\t\t************************\n" +
				fmt.Sprintf("\t\tHost Number: %d\tState: running\n\t\tscsi%d Channel 00 Id 0 Lun: 1\n", 3+i, 3+i) +
				"\t\t\tAttached scsi disk " + dev + "\t\tState: running\n"
		}
	}
	if n == 0 {
		return nil
	}
	return []byte("iSCSI Transport Class version 2.0-870\nversion 2.1.11\n" + out)
}

func (h *multipathHost) lsblk() []byte {
	var devices []iscsiBlock
	for _, portal := range mpPortals {
		if !h.sessions[portal] {
			continue
		}
		dev, hctl := h.disk(portal)
		disk := iscsiBlock{Path: "/dev/" + dev, Type: "disk", WWN: mpWWN, HCTL: hctl, FSType: "LVM2_member", UUID: sharedLVMPhysicalVolumeUUID(testVolumeGroup)}
		if h.mapped {
			disk.FSType, disk.UUID = "mpath_member", ""
			disk.Children = []iscsiBlock{{Path: mpMap, Type: "mpath", FSType: "LVM2_member", UUID: sharedLVMPhysicalVolumeUUID(testVolumeGroup)}}
		}
		devices = append(devices, disk)
	}
	out, _ := json.Marshal(iscsiBlockList{BlockDevices: devices})
	return out
}

func (h *multipathHost) run(_ context.Context, name string, args ...string) ([]byte, error) {
	h.calls = append(h.calls, name+" "+strings.Join(args, " "))
	portal := ""
	if i := slices.Index(args, "-p"); i >= 0 {
		portal = args[i+1]
	}
	switch {
	case name == "iscsiadm" && args[1] == "session":
		if out := h.session(args[3]); out != nil {
			return out, nil
		}
		return nil, exitError(h.t, 21)
	case name == "iscsiadm" && slices.Contains(args, "new"):
		path := iscsiNodePath(&protocol.ISCSIStorageSource{TargetIQN: mpTarget, Portal: portal})
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, err
		}
		return nil, os.WriteFile(path, []byte("node.startup = manual\nnode.session.auth.authmethod = None\n"), 0600)
	case name == "iscsiadm" && slices.Contains(args, "delete"):
		return nil, os.Remove(iscsiNodePath(&protocol.ISCSIStorageSource{TargetIQN: mpTarget, Portal: portal}))
	case name == "iscsiadm" && slices.Contains(args, "--login"):
		if h.unreachable[portal] {
			return nil, exitError(h.t, 8)
		}
		h.sessions[portal] = true
		return nil, nil
	case name == "iscsiadm" && slices.Contains(args, "--logout"):
		h.sessions[portal] = false
		return nil, nil
	case name == "iscsiadm", name == "systemctl", name == "virsh":
		return nil, nil
	case name == "udevadm" && args[0] == "info":
		dev := args[len(args)-1]
		return []byte("DEVPATH=/devices/platform/host3/session1/target3:0:0/3:0:0:1/block/" + filepath.Base(dev) + "\nDEVNAME=" + dev +
			"\nDEVTYPE=disk\nID_VENDOR=LIO-ORG\nID_MODEL=nex-shared\nID_SERIAL=" + h.serials[dev] + "\nID_SERIAL_SHORT=" + mpWWID +
			"\nID_WWN_WITH_EXTENSION=" + mpWWN + "\n"), nil
	case name == "udevadm":
		return nil, nil
	case name == "lsblk":
		return h.lsblk(), nil
	case name == "multipathd" && args[0] == "reconfigure":
		conf, err := os.ReadFile(multipathConfPath())
		if err != nil {
			return nil, err
		}
		h.mapped = strings.Contains(string(conf), mpSerial)
		if h.mapped {
			return nil, os.WriteFile(filepath.Join(multipathMapRoot, mpSerial), nil, 0600)
		}
		return nil, nil
	case name == "multipathd" && args[0] == "show":
		var out string
		for _, portal := range mpPortals {
			if dev, _ := h.disk(portal); h.sessions[portal] && h.mapped {
				out += dev + " " + mpSerial + " active\n"
			}
		}
		return []byte(out), nil
	case name == "multipath" && args[0] == "-f":
		if h.flushBusy {
			return []byte(mpSerial + ": map in use\n"), exitError(h.t, 1)
		}
		h.mapped = false
		return nil, os.Remove(filepath.Join(multipathMapRoot, args[1]))
	case name == "vgs":
		pv := mpMap
		if !h.mapped {
			pv = "/dev/sdb"
		}
		return []byte("  " + testVolumeGroupUUID + "|sanlock|1099507433472|1098433691648|" + pv + "\n"), nil
	case name == "vgchange" && slices.Contains(args, "--lockstart"):
		h.lockspace = newSharedLVMHost().lockspace
		return nil, nil
	case name == "vgchange" && slices.Contains(args, "--lockstop"):
		h.lockspace = ""
		return nil, nil
	case name == "lvmlockctl":
		return []byte(h.lockspace), nil
	}
	return nil, errors.New("unexpected command " + name + " " + strings.Join(args, " "))
}

func (h *multipathHost) index(call string) int {
	return slices.IndexFunc(h.calls, func(c string) bool { return strings.HasPrefix(c, call) })
}

func TestMultipathConfRendering(t *testing.T) {
	defaults := multipathConfHeader + `defaults {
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
	if got := multipathConf(nil); got != defaults {
		t.Fatalf("no multipath repositories:\n%s", got)
	}
	want := defaults + "blacklist_exceptions {\n\twwid \"^(36001405aa|36001405bb)$\"\n}\n"
	if got := multipathConf([]string{"36001405aa", "36001405bb"}); got != want {
		t.Fatalf("two repositories:\n%s", got)
	}
}

// lsblk 2.41 `--json --tree --output PATH,TYPE,UUID,WWN,FSTYPE,HCTL` with two paths under one map.
const multipathLsblk = `{
   "blockdevices": [
      {"path":"/dev/sda", "type":"disk", "uuid":null, "wwn":"0x5002538e40a1b2c3", "fstype":null, "hctl":"0:0:0:0",
         "children": [
            {"path":"/dev/sda1", "type":"part", "uuid":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", "wwn":"0x5002538e40a1b2c3", "fstype":"ext4", "hctl":null}
         ]
      },
      {"path":"/dev/sdb", "type":"disk", "uuid":null, "wwn":"0x6001405a1b2c3d4e5f60718293a4b5c6", "fstype":"mpath_member", "hctl":"3:0:0:1",
         "children": [
            {"path":"/dev/mapper/36001405a1b2c3d4e5f60718293a4b5c6", "type":"mpath", "uuid":"0123456789ab-cdef-0123-4567-89ab-cdef-0123456789abcdef", "wwn":null, "fstype":"LVM2_member", "hctl":null}
         ]
      },
      {"path":"/dev/sdc", "type":"disk", "uuid":null, "wwn":"0x6001405a1b2c3d4e5f60718293a4b5c6", "fstype":"mpath_member", "hctl":"4:0:0:1",
         "children": [
            {"path":"/dev/mapper/36001405a1b2c3d4e5f60718293a4b5c6", "type":"mpath", "uuid":"0123456789ab-cdef-0123-4567-89ab-cdef-0123456789abcdef", "wwn":null, "fstype":"LVM2_member", "hctl":null}
         ]
      }
   ]
}`

func TestSharedLVMPhysicalVolumeOnMultipath(t *testing.T) {
	v := multipathTestRegistration().Source.ISCSI
	fixture := strings.ReplaceAll(multipathLsblk, "0123456789ab-cdef-0123-4567-89ab-cdef-0123456789abcdef", sharedLVMPhysicalVolumeUUID(v.VolumeGroup))
	pv, err := sharedLVMPhysicalVolume([]byte(fixture), v, v.LUN)
	if err != nil || pv.Path != mpMap || canonicalWWID(pv.WWID) != mpWWID {
		t.Fatalf("two paths: %+v %v", pv, err)
	}
	for name, raw := range map[string]string{
		"path not under the map": strings.Replace(fixture, `"fstype":"mpath_member", "hctl":"4:0:0:1",
         "children": [
            {"path":"/dev/mapper/36001405a1b2c3d4e5f60718293a4b5c6", "type":"mpath", "uuid":"`+sharedLVMPhysicalVolumeUUID(v.VolumeGroup)+`", "wwn":null, "fstype":"LVM2_member", "hctl":null}
         ]`, `"fstype":"LVM2_member", "hctl":"4:0:0:1", "children": []`, 1),
		"two maps":       strings.Replace(fixture, `"path":"/dev/mapper/36001405a1b2c3d4e5f60718293a4b5c6"`, `"path":"/dev/mapper/36001405ffffffffffffffffffffffff"`, 1),
		"foreign pv":     multipathLsblk,
		"map not mpath":  strings.ReplaceAll(fixture, `"type":"mpath"`, `"type":"dm"`),
		"no path at all": `{"blockdevices":[]}`,
	} {
		if _, err := sharedLVMPhysicalVolume([]byte(raw), v, v.LUN); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A single-path repository never uses a disk multipath claimed.
	single := *v
	single.AdditionalPortals = nil
	if _, err := sharedLVMPhysicalVolume([]byte(fixture), &single, single.LUN); err == nil {
		t.Fatal("single path accepted a multipath member")
	}
}

func TestMultipathWWIDNeedsOneSerialOnEveryPath(t *testing.T) {
	h := newMultipathHost(t)
	h.sessions[mpPortals[0]], h.sessions[mpPortals[1]] = true, true
	v := multipathTestRegistration().Source.ISCSI
	if wwid, err := iscsiMultipathWWID(context.Background(), h.lsblk(), v); err != nil || wwid != mpSerial {
		t.Fatalf("wwid = %q, %v", wwid, err)
	}
	h.serials["/dev/sdc"] = "36001405ffffffffffffffffffffffff"
	if _, err := iscsiMultipathWWID(context.Background(), h.lsblk(), v); err == nil {
		t.Fatal("accepted paths with different ID_SERIAL")
	}
	h.serials["/dev/sdc"] = `3600140".*`
	if _, err := iscsiMultipathWWID(context.Background(), h.lsblk(), v); err == nil {
		t.Fatal("accepted an ID_SERIAL that is not safe in multipath.conf")
	}
}

// Every portal gets its own node with the path timeouts set before login; the map exists before
// the lockspace starts; LVM must use the map.
func TestPrepareMultipathISCSI(t *testing.T) {
	h := newMultipathHost(t)
	s := multipathTestRegistration()
	ctx := WithSanlockHostID(context.Background(), 2)
	a, err := prepareISCSI(ctx, s)
	if err != nil {
		t.Fatalf("prepare: %v\n%q", err, h.calls)
	}
	if a.Observed.ISCSI == nil || a.Observed.ISCSI.VolumeGroupUUID != testVolumeGroupUUID || canonicalWWID(a.Observed.ISCSI.WWID) != mpWWID {
		t.Fatalf("access = %+v", a)
	}
	for _, portal := range mpPortals {
		node := "iscsiadm -m node -T " + mpTarget + " -p " + portal
		login := h.index(node + " --login")
		for _, setting := range iscsiMultipathNodeSettings {
			if i := h.index(node + " --op update -n " + setting[0] + " -v " + setting[1]); i < 0 || i > login {
				t.Fatalf("%s: %s not set before login: %q", portal, setting[0], h.calls)
			}
		}
		if h.index(node+" --op update -n node.startup -v automatic") < login {
			t.Fatalf("%s: startup not automatic after login: %q", portal, h.calls)
		}
	}
	conf, err := os.ReadFile(multipathConfPath())
	if err != nil || !strings.Contains(string(conf), "wwid \"^("+mpSerial+")$\"") {
		t.Fatalf("multipath.conf = %q, %v", conf, err)
	}
	enable, reconfigure, lockstart := h.index("systemctl enable --now --no-reload multipathd.service"), h.index("multipathd reconfigure"), h.index("vgchange --lockstart")
	if enable < 0 || reconfigure < enable || lockstart < reconfigure {
		t.Fatalf("multipathd must build the map before the lockspace starts: %q", h.calls)
	}
	statuses, err := ISCSIPathStatuses(context.Background(), s)
	if err != nil || !slices.Equal(statuses, []protocol.ISCSIPathStatus{{Portal: mpPortals[0], State: "active"}, {Portal: mpPortals[1], State: "active"}}) {
		t.Fatalf("paths = %+v, %v", statuses, err)
	}
	// Inspection holds LVM to the map, never a path disk.
	s.Identity.ISCSI = a.Observed.ISCSI
	if _, err := inspectISCSI(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	h.mapped = false // lsblk and vgs now show LVM on /dev/sdb
	if _, err := inspectISCSI(context.Background(), s); err == nil {
		t.Fatal("inspection accepted LVM on a path disk")
	}
}

func TestPrepareMultipathISCSIWithOnePathDown(t *testing.T) {
	h := newMultipathHost(t)
	h.unreachable[mpPortals[1]] = true
	s := multipathTestRegistration()
	if _, err := prepareISCSI(WithSanlockHostID(context.Background(), 2), s); err != nil {
		t.Fatalf("one path must be enough: %v\n%q", err, h.calls)
	}
	statuses, err := ISCSIPathStatuses(context.Background(), s)
	if err != nil || !slices.Equal(statuses, []protocol.ISCSIPathStatus{{Portal: mpPortals[0], State: "active"}, {Portal: mpPortals[1], State: "missing"}}) {
		t.Fatalf("paths = %+v, %v", statuses, err)
	}

	h = newMultipathHost(t)
	h.unreachable[mpPortals[0]], h.unreachable[mpPortals[1]] = true, true
	if _, err := prepareISCSI(WithSanlockHostID(context.Background(), 2), s); err == nil {
		t.Fatal("prepared with no path")
	}
	if h.index("multipathd") >= 0 {
		t.Fatalf("no path must leave multipath alone: %q", h.calls)
	}
	for _, portal := range mpPortals {
		if _, err := os.Stat(iscsiNodePath(&protocol.ISCSIStorageSource{TargetIQN: mpTarget, Portal: portal})); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: rollback kept the node it created: %v", portal, err)
		}
	}
}

// A single-path repository keeps open-iscsi's timeouts and never touches multipath.
func TestSingleISCSIPathGetsNoMultipathSettings(t *testing.T) {
	h := newMultipathHost(t)
	s := multipathTestRegistration()
	s.Source.ISCSI.AdditionalPortals = nil
	if _, err := prepareISCSI(WithSanlockHostID(context.Background(), 2), s); err != nil {
		t.Fatalf("prepare: %v\n%q", err, h.calls)
	}
	for _, call := range h.calls {
		if strings.Contains(call, "timeo.") || strings.HasPrefix(call, "multipath") || strings.Contains(call, "multipathd.service") || strings.HasPrefix(call, "udevadm info") {
			t.Fatalf("single path ran %q", call)
		}
	}
	if _, err := os.Stat(multipathConfPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("single path wrote multipath.conf: %v", err)
	}
}

// Detach: lockspace stop, map flush, exception removal, then each portal's release. A busy map
// stops the detach with the paths still logged in, and every step can be repeated.
func TestDetachMultipathISCSIOrderAndReplay(t *testing.T) {
	h := newMultipathHost(t)
	s := multipathTestRegistration()
	ctx := context.Background()
	if _, err := prepareISCSI(WithSanlockHostID(ctx, 2), s); err != nil {
		t.Fatal(err)
	}
	record := multipathRecordPath(ctx, s.Source.ISCSI)

	h.flushBusy, h.calls = true, nil
	if err := detachISCSI(ctx, s); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("busy map: %v", err)
	}
	if stop, flush := h.index("vgchange --lockstop"), h.index("multipath -f "+mpSerial); stop < 0 || flush < stop {
		t.Fatalf("the lockspace must stop before the flush: %q", h.calls)
	}
	if h.index("iscsiadm -m node -T "+mpTarget+" -p "+mpPortals[0]+" --logout") >= 0 || !h.sessions[mpPortals[0]] || !h.mapped {
		t.Fatalf("a busy map lost its paths: %q", h.calls)
	}
	if _, err := os.Stat(record); err != nil {
		t.Fatalf("a busy map lost its record: %v", err)
	}

	h.flushBusy, h.calls = false, nil
	if err := detachISCSI(ctx, s); err != nil {
		t.Fatalf("detach: %v\n%q", err, h.calls)
	}
	flush, reconfigure := h.index("multipath -f "+mpSerial), h.index("multipathd reconfigure")
	first := len(h.calls)
	for _, portal := range mpPortals {
		logout := h.index("iscsiadm -m node -T " + mpTarget + " -p " + portal + " --logout")
		if logout < 0 || h.sessions[portal] {
			t.Fatalf("%s not released: %q", portal, h.calls)
		}
		first = min(first, logout)
	}
	if flush < 0 || reconfigure < flush || first < reconfigure {
		t.Fatalf("detach order: %q", h.calls)
	}
	conf, _ := os.ReadFile(multipathConfPath())
	if strings.Contains(string(conf), mpSerial) || h.mapped {
		t.Fatalf("exception kept: %q", conf)
	}
	if _, err := os.Stat(record); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("record kept: %v", err)
	}

	h.calls = nil
	if err := detachISCSI(ctx, s); err != nil || h.index("multipath -f") >= 0 || h.index("iscsiadm -m node") >= 0 {
		t.Fatalf("replay after detach: %v %q", err, h.calls)
	}
}

// The record goes last, so a retry after a crash or reboot at any step still knows the device.
func TestDetachMultipathISCSIReplayAfterEachStep(t *testing.T) {
	for name, crash := range map[string]func(ctx context.Context, h *multipathHost, record string) error{
		"after the flush": func(ctx context.Context, h *multipathHost, _ string) error {
			_, err := h.run(ctx, "multipath", "-f", mpSerial)
			return err
		},
		"reboot after the flush": func(ctx context.Context, h *multipathHost, _ string) error {
			if _, err := h.run(ctx, "multipath", "-f", mpSerial); err != nil {
				return err
			}
			_, err := h.run(ctx, "multipathd", "reconfigure") // boot rebuilds the map from the old file
			return err
		},
		"after the reconfigure": func(ctx context.Context, h *multipathHost, record string) error {
			if _, err := h.run(ctx, "multipath", "-f", mpSerial); err != nil {
				return err
			}
			return applyMultipathConf(ctx, filepath.Dir(record), record)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newMultipathHost(t)
			s := multipathTestRegistration()
			ctx := context.Background()
			if _, err := prepareISCSI(WithSanlockHostID(ctx, 2), s); err != nil {
				t.Fatal(err)
			}
			record := multipathRecordPath(ctx, s.Source.ISCSI)
			if err := crash(ctx, h, record); err != nil {
				t.Fatal(err)
			}
			rebuilt := h.mapped
			h.calls = nil
			if err := detachISCSI(ctx, s); err != nil {
				t.Fatalf("replay: %v %q", err, h.calls)
			}
			if flushed := h.index("multipath -f") >= 0; flushed != rebuilt {
				t.Fatalf("flushed = %v with the map rebuilt = %v: %q", flushed, rebuilt, h.calls)
			}
			conf, _ := os.ReadFile(multipathConfPath())
			if _, err := os.Stat(record); !errors.Is(err, os.ErrNotExist) || h.mapped || strings.Contains(string(conf), mpSerial) || h.sessions[mpPortals[0]] || h.sessions[mpPortals[1]] {
				t.Fatalf("replay left state: record %v, mapped %v, conf %q, sessions %v", err, h.mapped, conf, h.sessions)
			}
		})
	}
}

// A device multipathd keeps after the exception is gone stops the detach with its record kept.
func TestDetachMultipathISCSIRefusesAMapThatStays(t *testing.T) {
	h := newMultipathHost(t)
	s := multipathTestRegistration()
	ctx := context.Background()
	if _, err := prepareISCSI(WithSanlockHostID(ctx, 2), s); err != nil {
		t.Fatal(err)
	}
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		out, err := h.run(ctx, name, args...)
		if name == "multipathd" && args[0] == "reconfigure" {
			err = errors.Join(err, os.WriteFile(filepath.Join(multipathMapRoot, mpSerial), nil, 0600))
		}
		return out, err
	})
	if err := detachISCSI(ctx, s); err == nil || !strings.Contains(err.Error(), "still present") {
		t.Fatalf("detach: %v", err)
	}
	if _, err := os.Stat(multipathRecordPath(ctx, s.Source.ISCSI)); err != nil || !h.sessions[mpPortals[0]] {
		t.Fatalf("a remaining map lost its record or paths: %v %v", err, h.sessions)
	}
}

// A failed preparation removes the device it brought up from an earlier record, before logging
// out, and leaves a device whose paths were already up.
func TestPrepareMultipathISCSIRollbackRemovesItsDevice(t *testing.T) {
	h := newMultipathHost(t)
	s := multipathTestRegistration()
	ctx := WithSanlockHostID(context.Background(), 2)
	if _, err := prepareISCSI(ctx, s); err != nil {
		t.Fatal(err)
	}
	record := multipathRecordPath(ctx, s.Source.ISCSI)
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "vgs" {
			return nil, errors.New("vgs failed")
		}
		return h.run(ctx, name, args...)
	})

	h.calls = nil
	if _, err := prepareISCSI(ctx, s); err == nil {
		t.Fatal("prepared without the volume group")
	}
	if h.index("multipath -f") >= 0 || h.index("iscsiadm -m node -T "+mpTarget+" -p "+mpPortals[0]+" --logout") >= 0 || !h.mapped {
		t.Fatalf("a failed preparation removed the device of paths already up: %q", h.calls)
	}
	if _, err := os.Stat(record); err != nil {
		t.Fatal(err)
	}

	// After a reboot that lost the sessions, the earlier record is still there.
	h.sessions, h.mapped, h.calls = map[string]bool{}, false, nil
	if err := os.Remove(filepath.Join(multipathMapRoot, mpSerial)); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareISCSI(ctx, s); err == nil {
		t.Fatal("prepared without the volume group")
	}
	flush := h.index("multipath -f " + mpSerial)
	for _, portal := range mpPortals {
		if logout := h.index("iscsiadm -m node -T " + mpTarget + " -p " + portal + " --logout"); flush < 0 || logout < flush {
			t.Fatalf("%s: logout before the device was removed: %q", portal, h.calls)
		}
	}
	if _, err := os.Stat(record); !errors.Is(err, os.ErrNotExist) || h.mapped {
		t.Fatalf("rollback kept the device: %v %v", err, h.mapped)
	}
}

// Recheck logs in through a path that was down at attach, and leaves a single-path repository
// to readiness.
func TestReconnectISCSIPaths(t *testing.T) {
	h := newMultipathHost(t)
	h.unreachable[mpPortals[1]] = true
	s := multipathTestRegistration()
	ctx := context.Background()
	if _, err := prepareISCSI(WithSanlockHostID(ctx, 2), s); err != nil {
		t.Fatal(err)
	}
	if err := reconnectISCSIPaths(ctx, s); err == nil || !strings.Contains(err.Error(), mpPortals[1]) {
		t.Fatalf("a path still down: %v", err)
	}
	h.unreachable[mpPortals[1]], h.calls = false, nil
	if err := reconnectISCSIPaths(ctx, s); err != nil {
		t.Fatalf("reconnect: %v %q", err, h.calls)
	}
	if h.index("iscsiadm -m node -T "+mpTarget+" -p "+mpPortals[0]+" --login") >= 0 || h.index("iscsiadm -m node -T "+mpTarget+" -p "+mpPortals[1]+" --login") < 0 {
		t.Fatalf("logins: %q", h.calls)
	}
	statuses, err := ISCSIPathStatuses(ctx, s)
	if err != nil || !slices.Equal(statuses, []protocol.ISCSIPathStatus{{Portal: mpPortals[0], State: "active"}, {Portal: mpPortals[1], State: "active"}}) {
		t.Fatalf("paths = %+v, %v", statuses, err)
	}

	h = newMultipathHost(t)
	s.Source.ISCSI.AdditionalPortals = nil
	if _, err := prepareISCSI(WithSanlockHostID(ctx, 2), s); err != nil {
		t.Fatal(err)
	}
	h.sessions[mpPortals[0]], h.calls = false, nil
	if err := reconnectISCSIPaths(ctx, s); err != nil || len(h.calls) > 0 {
		t.Fatalf("single path: %v %q", err, h.calls)
	}
}

// LVM may name the multipath device /dev/dm-N; lsblk names it /dev/mapper/<wwid>.
func TestSharedLVMOnMultipathReportedAsDMNode(t *testing.T) {
	h := newMultipathHost(t)
	s := multipathTestRegistration()
	ctx := WithSanlockHostID(context.Background(), 2)
	a, err := prepareISCSI(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	s.Identity.ISCSI = a.Observed.ISCSI
	dev := t.TempDir()
	mapper := filepath.Join(dev, "mapper", mpSerial)
	if err := os.MkdirAll(filepath.Dir(mapper), 0700); err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{"dm-3", "dm-4"} {
		if err := os.WriteFile(filepath.Join(dev, node), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../dm-3", mapper); err != nil {
		t.Fatal(err)
	}
	for pv, want := range map[string]bool{filepath.Join(dev, "dm-3"): true, filepath.Join(dev, "dm-4"): false} {
		setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
			out, err := h.run(ctx, name, args...)
			out = []byte(strings.ReplaceAll(string(out), mpMap, mapper))
			if name == "vgs" {
				out = []byte(strings.ReplaceAll(string(out), mapper, pv))
			}
			return out, err
		})
		if _, err := inspectISCSI(ctx, s); (err == nil) != want {
			t.Errorf("inspect with LVM on %s: %v", filepath.Base(pv), err)
		}
		if err := InspectBondStorageLVMPath(ctx, s); (err == nil) != want {
			t.Errorf("bond guard with LVM on %s: %v", filepath.Base(pv), err)
		}
	}
}

// Detaching one multipath repository keeps the other's exception.
func TestMultipathExceptionsCoverEveryAttachedRepository(t *testing.T) {
	setForTest(t, &iscsiOwnerRoot, t.TempDir())
	setForTest(t, &sanlockRuntimeRoot, t.TempDir())
	setForTest(t, &multipathMapRoot, t.TempDir())
	setForTest(t, &nativeRun, func(context.Context, string, ...string) ([]byte, error) { return nil, nil })
	ctx := context.Background()
	a := multipathTestRegistration().Source.ISCSI
	b := *a
	b.WWID = "6001405bbbbbbbbbbbbbbbbbbbbbbbbb"
	for _, v := range []*protocol.ISCSIStorageSource{a, &b} {
		record := multipathRecordPath(ctx, v)
		if err := os.MkdirAll(filepath.Dir(record), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(record, []byte(multipathRecordHeader+"wwid=3"+canonicalWWID(v.WWID)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := detachISCSIMultipath(ctx, a); err != nil {
		t.Fatal(err)
	}
	conf, _ := os.ReadFile(multipathConfPath())
	if !strings.Contains(string(conf), "wwid \"^(36001405bbbbbbbbbbbbbbbbbbbbbbbbb)$\"") {
		t.Fatalf("multipath.conf = %q", conf)
	}
}

func TestISCSIPortalSetsConflict(t *testing.T) {
	single := multipathTestRegistration()
	single.Source.ISCSI = &protocol.ISCSIStorageSource{Portal: "198.51.100.10", TargetIQN: mpTarget, LUN: 2, WWID: "6001405ccccccccccccccccccccccccc", Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: testVolumeGroup}
	multi := multipathTestRegistration()
	if !storageSourcesConflict(single, multi) || !storageSourcesConflict(multi, single) {
		t.Fatal("a single path on a multipath repository's portal must conflict")
	}
	single.Source.ISCSI.Portal = "203.0.113.10"
	if storageSourcesConflict(single, multi) {
		t.Fatal("disjoint portals of different LUNs conflict")
	}
	single.Source.ISCSI.TargetIQN, single.Source.ISCSI.WWID = "iqn.2003-01.example:other", mpWWID
	if !storageSourcesConflict(single, multi) {
		t.Fatal("the same LUN through another target must conflict")
	}
	changed := multipathTestRegistration()
	changed.Source.ISCSI.AdditionalPortals = nil
	if !storageSourceChanged(multi, changed) {
		t.Fatal("dropping a portal is not a source change")
	}
	same := multipathTestRegistration()
	same.Source.ISCSI.Portal = "192.0.2.10"
	if storageSourceChanged(multi, same) {
		t.Fatal("the default port changed the source")
	}
}

func TestDiscoverISCSIAdvertisesEveryPortalOfATarget(t *testing.T) {
	setForTest(t, &nativeRun, func(context.Context, string, ...string) ([]byte, error) {
		return []byte("192.0.2.10:3260,1 " + mpTarget + "\n198.51.100.10:3260,1 " + mpTarget + "\n[2001:db8::10]:3260,1 " + mpTarget +
			"\n192.0.2.10:3260,1 " + mpTarget + "\n192.0.2.10:3260,1 iqn.2003-01.example:other\n"), nil
	})
	got, err := discoverISCSI(context.Background(), protocol.StorageDiscoveryRequest{Kind: protocol.StorageKindISCSI, Server: "192.0.2.10"})
	if err != nil || len(got) != 2 {
		t.Fatalf("candidates = %+v, %v", got, err)
	}
	if got[0].Source.ISCSI.TargetIQN != mpTarget || got[0].Source.ISCSI.Portal != "192.0.2.10" || !slices.Equal(got[0].AdvertisedPortals, mpPortals) {
		t.Fatalf("multipath target = %+v", got[0])
	}
	if !slices.Equal(got[1].AdvertisedPortals, []string{"192.0.2.10:3260"}) {
		t.Fatalf("single portal target = %+v", got[1])
	}
}

// lsblk 2.41 initialization columns with both paths under one map.
func multipathInitializationLsblk(t *testing.T, edit func(disks []initializationBlock)) []byte {
	t.Helper()
	ro := false
	m := initializationBlock{Path: mpMap, MajorMinor: "254:3", Type: "mpath", Size: 1 << 40, RO: &ro, Mountpoints: []string{""}, SectorBytes: 512}
	disks := []initializationBlock{
		{Path: "/dev/sdb", MajorMinor: "8:16", Type: "disk", HCTL: "3:0:0:1", WWN: mpWWN, Size: 1 << 40, RO: &ro, FSType: "mpath_member", Mountpoints: []string{""}, Children: []initializationBlock{m}},
		{Path: "/dev/sdc", MajorMinor: "8:32", Type: "disk", HCTL: "4:0:0:1", WWN: mpWWN, Size: 1 << 40, RO: &ro, FSType: "mpath_member", Mountpoints: []string{""}, Children: []initializationBlock{m}},
	}
	if edit != nil {
		edit(disks)
	}
	raw, _ := json.Marshal(map[string]any{"blockdevices": disks})
	return raw
}

func TestInitializationUsesTheMultipathDevice(t *testing.T) {
	h := newMultipathHost(t)
	h.sessions[mpPortals[0]], h.sessions[mpPortals[1]] = true, true
	s := multipathTestRegistration()
	intent := iscsiInitializationIntent{SizeBytes: 1 << 40}
	holders := t.TempDir()
	setForTest(t, &initializeISCSIHolders, func(path string) ([]os.DirEntry, error) { return os.ReadDir(filepath.Join(holders, path)) })
	for _, dir := range []string{"/sys/class/block/sdb/holders/dm-3", "/sys/class/block/sdc/holders/dm-3", "/sys/dev/block/254:3/holders"} {
		if err := os.MkdirAll(filepath.Join(holders, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for name, edit := range map[string]func([]initializationBlock){
		"valid":           nil,
		"path not mapped": func(d []initializationBlock) { d[1].Children[0].Type = "part" },
		"two maps":        func(d []initializationBlock) { d[1].Children[0].Path = "/dev/mapper/other" },
		"map size":        func(d []initializationBlock) { d[0].Children[0].Size--; d[1].Children[0].Size-- },
		"wrong path hctl": func(d []initializationBlock) { d[1].HCTL = "5:0:0:1" },
		"map readonly":    func(d []initializationBlock) { ro := true; d[0].Children[0].RO = &ro; d[1].Children[0].RO = &ro },
		"path mounted":    func(d []initializationBlock) { d[1].Mountpoints = []string{"/mnt"} },
		"map in use by vg": func(d []initializationBlock) {
			// lsblk --tree repeats the map's subtree under each path disk.
			for i := range d {
				d[i].Children[0].Children = []initializationBlock{{Path: "/dev/mapper/vg-lv", Type: "lvm", Mountpoints: []string{"/srv"}}}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			raw := multipathInitializationLsblk(t, edit)
			setForTest(t, &nativeRun, func(ctx context.Context, command string, args ...string) ([]byte, error) {
				if command == "lsblk" {
					return raw, nil
				}
				return h.run(ctx, command, args...)
			})
			b, err := initializationDevice(context.Background(), s, intent)
			if err == nil {
				err = initializationUnused(context.Background(), b)
			}
			if name != "valid" {
				if err == nil {
					t.Fatal("accepted")
				}
				return
			}
			if err != nil || b.Path != mpMap || len(b.paths) != 2 {
				t.Fatalf("map = %+v, %v", b, err)
			}
		})
	}
	// A path held by anything but its own map, or a map with a holder, is in use.
	raw := multipathInitializationLsblk(t, nil)
	setForTest(t, &nativeRun, func(ctx context.Context, command string, args ...string) ([]byte, error) {
		if command == "lsblk" {
			return raw, nil
		}
		return h.run(ctx, command, args...)
	})
	b, err := initializationDevice(context.Background(), s, intent)
	if err != nil {
		t.Fatal(err)
	}
	for _, holder := range []string{"/sys/class/block/sdc/holders/md0", "/sys/dev/block/254:3/holders/dm-4"} {
		if err := os.MkdirAll(filepath.Join(holders, holder), 0700); err != nil {
			t.Fatal(err)
		}
		if err := initializationUnused(context.Background(), b); err == nil {
			t.Fatalf("accepted holder %s", holder)
		}
		if err := os.Remove(filepath.Join(holders, holder)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInspectBondStorageLVMPathOnMultipath(t *testing.T) {
	h := newMultipathHost(t)
	h.sessions[mpPortals[1]], h.mapped = true, true
	s := multipathTestRegistration()
	s.Identity.ISCSI = &protocol.ISCSIStorageIdentity{TargetIQN: mpTarget, LUN: 1, WWID: mpWWN, VolumeGroupUUID: testVolumeGroupUUID}
	if err := InspectBondStorageLVMPath(context.Background(), s); err != nil {
		t.Fatalf("one path: %v", err)
	}
	h.sessions[mpPortals[1]] = false
	if err := InspectBondStorageLVMPath(context.Background(), s); err == nil {
		t.Fatal("accepted no path")
	}
}
