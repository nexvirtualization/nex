// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const (
	testVolumeGroup     = "nex_0123456789abcdef0123456789abcdef"
	testVolumeGroupUUID = "Xy3abc-1234-5678-9abc-def0-1234-567890"
)

func sharedLVMTestRegistration() protocol.StorageRegistration {
	s := initializationTestRegistration()
	s.Source.ISCSI = &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-01.test:shared", LUN: 1,
		WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: testVolumeGroup}
	return s
}

// sharedLVMHost fakes one logged-in host whose LUN carries the repository's volume group.
type sharedLVMHost struct {
	session, lockspace string
	pv                 iscsiBlock
	vgs                string
	vgsErr             error
	calls              []string
}

func newSharedLVMHost() *sharedLVMHost {
	return &sharedLVMHost{
		session:   initializationSession,
		pv:        iscsiBlock{Path: "/dev/sdz", Type: "disk", UUID: sharedLVMPhysicalVolumeUUID(testVolumeGroup), WWN: "3600508b400105e210000900000490000", FSType: "LVM2_member", HCTL: "4:0:0:1"},
		vgs:       "  " + testVolumeGroupUUID + "|sanlock|1099507433472|1098433691648|/dev/sdz\n",
		lockspace: "info=ls ls_name=lvm_" + testVolumeGroup + " vg_name=" + testVolumeGroup + " vg_uuid=" + testVolumeGroupUUID + " vg_sysid=. vg_args=1.0.0:lvmlock lm_type=sanlock host_id=2 create_fail=0 create_done=1 thread_work=0\n",
	}
}

func (h *sharedLVMHost) run(_ context.Context, name string, args ...string) ([]byte, error) {
	h.calls = append(h.calls, name+" "+strings.Join(args, " "))
	switch name {
	case "iscsiadm":
		return []byte(h.session), nil
	case "udevadm", "vgchange", "systemctl":
		return nil, nil
	case "virsh":
		if slices.Equal(args, []string{"--connect", "qemu:///system", "list", "--uuid"}) {
			return nil, nil // this fixture host has no active libvirt domains
		}
	case "lsblk":
		return json.Marshal(iscsiBlockList{BlockDevices: []iscsiBlock{h.pv}})
	case "vgs":
		return []byte(h.vgs), h.vgsErr
	case "lvmlockctl":
		return []byte("info=client pid=1 fd=3 pi=0 id=1 name=vgs\n" + h.lockspace), nil
	}
	return nil, errors.New("unexpected command " + name)
}

func (h *sharedLVMHost) ran(prefix string) bool {
	return slices.ContainsFunc(h.calls, func(call string) bool { return strings.HasPrefix(call, prefix) })
}

// The access probe reports a member usable only when the target is logged in, the LUN carries
// this repository's physical volume, the volume group is a sanlock one with the recorded UUID,
// and this host finished starting its lockspace. Capacity is the volume group's free space.
func TestSharedLVMAccessProbe(t *testing.T) {
	s := sharedLVMTestRegistration()
	s.Identity.ISCSI = &protocol.ISCSIStorageIdentity{TargetIQN: s.Source.ISCSI.TargetIQN, LUN: 1, WWID: s.Source.ISCSI.WWID, VolumeGroupUUID: testVolumeGroupUUID}
	for name, edit := range map[string]func(*sharedLVMHost){
		"logged out": func(h *sharedLVMHost) {
			h.session = strings.ReplaceAll(h.session, "iqn.2026-01.test:shared", "iqn.2026-01.test:other")
		},
		"foreign pv":        func(h *sharedLVMHost) { h.pv.UUID = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-000000" },
		"wrong lun":         func(h *sharedLVMHost) { h.pv.HCTL = "4:0:0:2" },
		"vg missing":        func(h *sharedLVMHost) { h.vgs, h.vgsErr = "", errors.New("Volume group not found") },
		"not sanlock":       func(h *sharedLVMHost) { h.vgs = strings.Replace(h.vgs, "|sanlock|", "||", 1) },
		"other pv":          func(h *sharedLVMHost) { h.vgs = strings.Replace(h.vgs, "/dev/sdz", "/dev/sdy", 1) },
		"two pvs":           func(h *sharedLVMHost) { h.vgs += h.vgs },
		"lockspace stopped": func(h *sharedLVMHost) { h.lockspace = "" },
		"lockspace starting": func(h *sharedLVMHost) {
			h.lockspace = strings.Replace(h.lockspace, "create_done=1", "create_done=0", 1)
		},
		"lockspace failed": func(h *sharedLVMHost) {
			h.lockspace = strings.Replace(h.lockspace, "create_fail=0", "create_fail=1", 1)
		},
		"recreated vg": func(h *sharedLVMHost) {
			h.vgs = strings.Replace(h.vgs, testVolumeGroupUUID, "Other0-1234-5678-9abc-def0-1234-567890", 1)
		},
		"lockspace other vg": func(h *sharedLVMHost) {
			h.lockspace = strings.Replace(h.lockspace, "vg_uuid="+testVolumeGroupUUID, "vg_uuid=Other0-1234", 1)
		},
		"healthy": func(*sharedLVMHost) {},
		"healthy dashless id": func(h *sharedLVMHost) {
			h.lockspace = strings.Replace(h.lockspace, testVolumeGroupUUID, strings.ReplaceAll(testVolumeGroupUUID, "-", ""), 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSharedLVMHost()
			edit(h)
			setForTest(t, &nativeRun, h.run)
			a, err := inspectISCSI(context.Background(), s)
			if !strings.HasPrefix(name, "healthy") {
				if err == nil {
					t.Fatalf("probe accepted %s: %+v", name, a)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if a.Path != "/dev/"+testVolumeGroup || a.Total != 1099507433472 || a.Available != 1098433691648 || a.Observed.ISCSI.VolumeGroupUUID != testVolumeGroupUUID {
				t.Fatalf("access = %+v", a)
			}
			if h.ran("vgchange") || h.ran("iscsiadm -m node") {
				t.Fatalf("inspection changed the host: %q", h.calls)
			}
			// A locked vgs runs a sanlock ballot on the shared LUN every probe tick.
			if !h.ran("vgs --nolocking") {
				t.Fatalf("inspection did not report without the lock: %q", h.calls)
			}
			for _, call := range h.calls {
				if strings.HasPrefix(call, "vgs ") && !strings.HasPrefix(call, "vgs --nolocking") {
					t.Fatalf("inspection took the volume group lock: %q", h.calls)
				}
			}
		})
	}
	unrecorded := s
	unrecorded.Identity = protocol.StorageIdentity{}
	setForTest(t, &nativeRun, newSharedLVMHost().run)
	if _, err := inspectISCSI(context.Background(), unrecorded); err == nil {
		t.Fatal("probe accepted a volume group without its recorded UUID")
	}
}

// A host joins a lockspace it has not joined or failed to join, and leaves a running start alone.
func TestStartSharedLVMLockspaceStartsOnlyWhenNeeded(t *testing.T) {
	for name, start := range map[string]struct {
		lockspace string
		want      bool
	}{
		"started":  {newSharedLVMHost().lockspace, false},
		"starting": {strings.Replace(newSharedLVMHost().lockspace, "create_done=1", "create_done=0", 1), false},
		"stopped":  {"", true},
		"failed":   {strings.Replace(newSharedLVMHost().lockspace, "create_fail=0", "create_fail=1", 1), true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSharedLVMHost()
			h.lockspace = start.lockspace
			setForTest(t, &nativeRun, h.run)
			if err := StartSharedLVMLockspace(context.Background(), testVolumeGroup); err != nil {
				t.Fatal(err)
			}
			if started := h.ran("vgchange --lockstart " + testVolumeGroup); started != start.want {
				t.Fatalf("lockstart ran=%v: %q", started, h.calls)
			}
		})
	}
	if err := StartSharedLVMLockspace(context.Background(), "vg_data"); err == nil {
		t.Fatal("started a volume group Core does not name")
	}
}

// Detach leaves the lockspace before it logs out; lvmlockd's refusal while a volume is active
// here keeps the session, so a running VM is never cut off.
func TestDetachSharedLVMStopsTheLockspaceFirst(t *testing.T) {
	setForTest(t, &iscsiNodeRoot, t.TempDir())
	setForTest(t, &iscsiOwnerRoot, t.TempDir())
	s := sharedLVMTestRegistration()
	for _, active := range []bool{true, false} {
		h := newSharedLVMHost()
		setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "vgchange" && active {
				h.calls = append(h.calls, name+" "+strings.Join(args, " "))
				return nil, errors.New("LVs must be inactive before vgchange --lockstop")
			}
			return h.run(ctx, name, args...)
		})
		err := detachISCSI(context.Background(), s)
		if !h.ran("vgchange --lockstop "+testVolumeGroup) || (err != nil) != active || h.ran("iscsiadm -m node") {
			t.Fatalf("active=%v: err=%v calls=%q", active, err, h.calls)
		}
	}
}

// A member that joins prepares the volume group the master created: it never writes the LUN,
// it starts the lockspace, and it reports the observed identity for the master to compare.
func TestPrepareSharedLVMJoinsWithoutWriting(t *testing.T) {
	root := t.TempDir()
	setForTest(t, &sanlockRuntimeRoot, root)
	isolateLibvirtRestart(t)
	h := newSharedLVMHost()
	h.lockspace = ""
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "vgchange" {
			h.lockspace = newSharedLVMHost().lockspace
		}
		return h.run(ctx, name, args...)
	})
	s := sharedLVMTestRegistration()
	if _, err := prepareSharedLVM(context.Background(), s); err == nil {
		t.Fatal("prepared without this host's cluster sanlock host ID")
	}
	a, err := prepareSharedLVM(WithSanlockHostID(context.Background(), 2), s)
	if err != nil {
		t.Fatal(err)
	}
	if a.Observed.ISCSI == nil || a.Observed.ISCSI.VolumeGroupUUID != testVolumeGroupUUID || a.Path != "/dev/"+testVolumeGroup {
		t.Fatalf("access = %+v", a)
	}
	for _, write := range []string{"wipefs", "pvcreate", "vgcreate"} {
		if h.ran(write) {
			t.Fatalf("a joining host wrote the LUN: %q", h.calls)
		}
	}
	if !h.ran("vgchange --lockstart " + testVolumeGroup) {
		t.Fatalf("lockspace not started: %q", h.calls)
	}
	conf, err := os.ReadFile(filepath.Join(root, "etc/lvm/lvmlocal.conf"))
	if err != nil || !strings.Contains(string(conf), "use_lvmlockd = 1") || !strings.Contains(string(conf), "host_id = 2\n") {
		t.Fatalf("lvmlocal.conf = %q, %v", conf, err)
	}
	// A journal replay without the host ID uses the runtime cluster state already configured.
	if _, err := prepareSharedLVM(context.Background(), s); err != nil {
		t.Fatalf("replay after configuration: %v", err)
	}
}

// A preparation that logged in and joined the lockspace, then failed, leaves the lockspace
// before the rollback logs out. If lvmlockd refuses to leave, the session stays under it and
// the outcome is reported uncertain.
func TestPreparedSharedLVMFailureLeavesTheLockspaceBeforeLogout(t *testing.T) {
	for _, stopRefused := range []bool{false, true} {
		setForTest(t, &iscsiNodeRoot, t.TempDir())
		setForTest(t, &iscsiOwnerRoot, t.TempDir())
		setForTest(t, &sanlockRuntimeRoot, t.TempDir())
		isolateLibvirtRestart(t)
		s := sharedLVMTestRegistration()
		h := newSharedLVMHost()
		h.lockspace = ""
		h.vgsErr = errors.New("volume group metadata read failed")
		loggedIn := false
		var calls []string
		setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			switch {
			case name == "iscsiadm" && slices.Contains(args, "session"):
				if !loggedIn {
					return nil, iscsiNoSessionTestError(t)
				}
			case name == "iscsiadm" && slices.Contains(args, "new"):
				path := iscsiNodePath(s.Source.ISCSI)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					return nil, err
				}
				return nil, os.WriteFile(path, []byte("node.startup = manual\n"), 0600)
			case name == "iscsiadm" && slices.Contains(args, "--login"):
				loggedIn = true
				return nil, nil
			case name == "iscsiadm" && slices.Contains(args, "--logout"):
				loggedIn = false
				return nil, nil
			case name == "vgchange" && slices.Contains(args, "--lockstart"):
				h.lockspace = newSharedLVMHost().lockspace
			case name == "vgchange" && slices.Contains(args, "--lockstop"):
				if stopRefused {
					return nil, errors.New("LVs must be inactive before vgchange --lockstop")
				}
				h.lockspace = ""
			}
			return h.run(ctx, name, args...)
		})
		_, err := prepareISCSI(WithSanlockHostID(context.Background(), 2), s)
		stop := slices.Index(calls, "vgchange --lockstop "+testVolumeGroup)
		logout := slices.IndexFunc(calls, func(call string) bool { return strings.HasSuffix(call, "--logout") })
		if err == nil || stop < 0 {
			t.Fatalf("stopRefused=%v: err=%v calls=%q", stopRefused, err, calls)
		}
		if stopRefused {
			if !errors.Is(err, ErrStorageRollbackUncertain) || logout >= 0 || !loggedIn {
				t.Fatalf("a lockspace that could not be left lost its session: err=%v calls=%q", err, calls)
			}
			continue
		}
		if logout < stop || loggedIn || h.lockspace != "" {
			t.Fatalf("logout must follow leaving the lockspace: err=%v calls=%q", err, calls)
		}
	}
}

// A lockspace start can outlast the first observation; preparation waits for lvmlockd to finish
// it instead of failing on "still starting", within a bound.
func TestPrepareSharedLVMWaitsForTheLockspaceStart(t *testing.T) {
	setForTest(t, &sanlockRuntimeRoot, t.TempDir())
	isolateLibvirtRestart(t)
	setForTest(t, &sharedLVMLockspacePoll, time.Millisecond)
	for _, finishes := range []bool{true, false} {
		h := newSharedLVMHost()
		started := h.lockspace
		h.lockspace = strings.Replace(started, "create_done=1", "create_done=0", 1)
		reads := 0
		setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "lvmlockctl" {
				if reads++; reads == 4 && finishes {
					h.lockspace = started
				}
			}
			return h.run(ctx, name, args...)
		})
		if !finishes {
			setForTest(t, &sharedLVMLockspaceStartWait, 20*time.Millisecond)
		}
		_, err := prepareSharedLVM(WithSanlockHostID(context.Background(), 2), sharedLVMTestRegistration())
		if finishes && err != nil {
			t.Fatalf("a start that completed was not waited for: %v", err)
		}
		if !finishes && (!errors.Is(err, ErrStorageRollbackUncertain) || !strings.Contains(err.Error(), "still starting") ||
			h.session != initializationSession || h.lockspace == "" || h.ran("iscsiadm -m node")) {
			t.Fatalf("an unfinished start must remain uncertain with its session and lockspace retained: %v, calls=%q", err, h.calls)
		}
	}
}

// lvmlockctl --dump receives lvmlockd's answer on one fixed abstract socket, so a second dump
// running at the same time fails to bind it and exits 158 (-EADDRINUSE). The probe tick and an
// operation on the same host read the lockspace concurrently; neither may see that failure.
func TestSharedLVMLockspaceReadsDoNotOverlap(t *testing.T) {
	h := newSharedLVMHost()
	var running atomic.Int32
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name != "lvmlockctl" {
			return h.run(ctx, name, args...)
		}
		defer running.Add(-1)
		if running.Add(1) > 1 {
			return nil, errors.New("lvmlockctl failed: exit status 158")
		}
		time.Sleep(2 * time.Millisecond)
		return []byte(h.lockspace), nil
	})
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := sharedLVMLockspace(context.Background(), testVolumeGroup); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("a concurrent lockspace read failed: %v", err)
	}
}

func TestEnsureSharedLVMRuntimeConfiguresTheHostIDOnce(t *testing.T) {
	root := t.TempDir()
	setForTest(t, &sanlockRuntimeRoot, root)
	isolateLibvirtRestart(t)
	var calls []string
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	})
	if EnsureSharedLVMRuntime(context.Background(), 0) == nil || EnsureSharedLVMRuntime(context.Background(), protocol.ClusterSanlockMaxHostID+1) == nil {
		t.Fatal("accepted a host ID sanlock cannot use")
	}
	if len(calls) != 0 {
		t.Fatalf("an invalid host ID ran %q", calls)
	}
	path := filepath.Join(root, "etc/lvm/lvmlocal.conf")
	for _, id := range []uint64{3, 3, 7} {
		if err := EnsureSharedLVMRuntime(context.Background(), id); err != nil {
			t.Fatal(err)
		}
		conf, _ := os.ReadFile(path)
		if string(conf) != lvmLocalConf(id) {
			t.Fatalf("lvmlocal.conf = %q", conf)
		}
	}
	enable := slices.Index(calls, "systemctl enable --now --no-reload wdmd.service sanlock.service")
	lockd := slices.Index(calls, "systemctl enable --now --no-reload lvmlockd.service")
	if enable < 0 || lockd < enable {
		t.Fatalf("lvmlockd must start after sanlock: %q", calls)
	}
}

// A confirmed initialization erases the LUN and writes the physical volume and the sanlock
// volume group only after the intent is durable; a LUN this host uses is refused unwritten.
// LVM writes by /dev name, so a name the kernel gave another disk after the wipe stops it.
func TestInitializeSharedLVMWritesTheVolumeGroupAfterTheIntent(t *testing.T) {
	for _, outcome := range []string{
		"success", "filesystem", "partitioned", "mounted", "held", "started-error", "pv-error", "vg-error", "renamed",
		"missing-wipefs", "missing-pvcreate", "missing-vgcreate", "missing-vgchange",
		"missing-vgs", "missing-lvmlockctl", "missing-pvs", "missing-pvremove", "missing-udevadm",
	} {
		t.Run(outcome, func(t *testing.T) {
			setForTest(t, &sharedLVMTool, func(name string) (string, error) {
				if outcome == "missing-"+name {
					return "", exec.ErrNotFound
				}
				return "/usr/sbin/" + name, nil
			})
			_, b := initializationFixture(t)
			if outcome == "filesystem" {
				b.UUID, b.FSType = "12345678-1234-4234-8234-123456789012", "ext4"
			}
			if outcome == "partitioned" {
				b.PTType = "gpt"
				b.Children = []initializationBlock{{Path: "/dev/sdz1", Type: "part", UUID: "12345678-1234-4234-8234-123456789012", FSType: "xfs", Mountpoints: []string{""}}}
			}
			if outcome == "mounted" {
				b.Mountpoints = []string{"/mnt/storage"}
			}
			s := sharedLVMTestRegistration()
			fakeDevice := filepath.Join(t.TempDir(), "disk")
			if err := os.WriteFile(fakeDevice, nil, 0600); err != nil {
				t.Fatal(err)
			}
			setForTest(t, &initializeISCSIOpen, func(string, string) (*os.File, error) { return os.Open(fakeDevice) })
			setForTest(t, &initializeISCSIHolders, func(string) ([]os.DirEntry, error) {
				if outcome == "held" {
					return []os.DirEntry{nil}, nil
				}
				return nil, nil
			})
			setForTest(t, &initializationDeviceNumber, func(path string) (string, error) {
				if path != b.Path {
					t.Fatalf("bound %s", path)
				}
				if outcome == "renamed" {
					return "8:16", nil
				}
				return b.MajorMinor, nil
			})
			started := 0
			var writes []string
			setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
				switch name {
				case "iscsiadm":
					return []byte(initializationSession), nil
				case "lsblk":
					return json.Marshal(map[string]any{"blockdevices": []initializationBlock{b}})
				case "wipefs", "pvcreate", "vgcreate":
					if started != 1 {
						t.Fatalf("%s ran before the intent was durable", name)
					}
					writes = append(writes, name+" "+strings.Join(args, " "))
					if outcome == "missing-"+name {
						return nil, exec.ErrNotFound
					}
					if outcome == "pv-error" && name == "pvcreate" || outcome == "vg-error" && name == "vgcreate" {
						return nil, errors.New("interrupted")
					}
					return nil, nil
				}
				t.Fatalf("unexpected native command %s %v", name, args)
				return nil, nil
			})
			err := initializeSharedLVM(context.Background(), s, iscsiInitialization{SizeBytes: b.Size, Started: func() error {
				started++
				if outcome == "started-error" {
					return errors.New("journal unavailable")
				}
				return nil
			}})
			if missing, ok := strings.CutPrefix(outcome, "missing-"); ok {
				if err == nil || !strings.Contains(err.Error(), missing) || started != 0 || len(writes) != 0 || errors.Is(err, ErrStorageRollbackUncertain) {
					t.Fatalf("missing %s: started=%d writes=%q err=%v", missing, started, writes, err)
				}
				return
			}
			switch outcome {
			case "mounted", "held", "started-error":
				if err == nil || len(writes) != 0 || errors.Is(err, ErrStorageRollbackUncertain) {
					t.Fatalf("refusal wrote %q, err=%v", writes, err)
				}
				return
			case "pv-error", "vg-error":
				if !errors.Is(err, ErrStorageRollbackUncertain) {
					t.Fatalf("uncertain outcome misreported: %v", err)
				}
				return
			case "renamed":
				if !errors.Is(err, ErrStorageRollbackUncertain) || len(writes) != 1 || !strings.HasPrefix(writes[0], "wipefs ") {
					t.Fatalf("LVM wrote through a reused device name: %q, err=%v", writes, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"wipefs --all ", "pvcreate --config global/use_lvmlockd=0 --uuid 012345-6789-abcd-ef01-2345-6789-abcdef --norestorefile /dev/sdz", "vgcreate --shared --locktype sanlock " + testVolumeGroup + " /dev/sdz"}
			if len(writes) != 3 || !strings.HasPrefix(writes[0], want[0]+"/proc/") || writes[1] != want[1] || writes[2] != want[2] {
				t.Fatalf("writes = %q", writes)
			}
		})
	}
}

// The volume group name is generated and journaled before the LUN is written, a crash after
// writing began never writes again, and abandon is refused while the LUN carries the volume
// group. A physical volume Core wrote without its volume group is Core's own partial write:
// abandon removes it and releases the LUN.
func TestSharedLVMInitializationIsJournaledAndAbandonable(t *testing.T) {
	setForTest(t, &storagePrepareAtFn, storagePrepareAtFn)
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	wwid := "3600508b400105e210000900000490000"
	command := protocol.Command{OperationID: "initialize-1", Kind: "storage-register",
		Storage: &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "SAN", Kind: protocol.StorageKindISCSI,
			Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-01.test:shared", LUN: 1, WWID: wwid, Mode: protocol.ISCSIModeSharedLVM}}},
		StorageInitialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + wwid}}
	var vg string
	storagePrepareAtFn = func(ctx context.Context, s protocol.StorageRegistration, _ string) (storageAccess, error) {
		initialization, ok := ctx.Value(iscsiInitializeKey{}).(iscsiInitialization)
		vg = s.Source.ISCSI.VolumeGroup
		if !ok || !sharedVolumeGroupName.MatchString(vg) {
			t.Fatalf("initialization intent = %+v, source %+v", initialization, s.Source.ISCSI)
		}
		if err := initialization.Started(); err != nil {
			t.Fatal(err)
		}
		return storageAccess{}, errors.New("power lost")
	}
	if result, err := e.Execute(context.Background(), command, nil); err != nil || result.Status != "needs_attention" {
		t.Fatalf("interrupted initialization = %+v, %v", result, err)
	}
	js, err := e.journals()
	if err != nil || len(js) != 1 || js[0].Stage != "initializing" || js[0].AppliedStorage.Source.ISCSI.VolumeGroup != vg {
		t.Fatalf("journal = %+v, %v", js, err)
	}
	_, lun := initializationFixture(t)
	setForTest(t, &initializeISCSIHolders, func(string) ([]os.DirEntry, error) { return nil, nil })
	setForTest(t, &initializationDeviceNumber, func(string) (string, error) { return lun.MajorMinor, nil })
	carried, pvGroup := sharedLVMPhysicalVolumeUUID(vg), vg
	var writes []string
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "iscsiadm":
			return []byte(initializationSession), nil
		case "lsblk":
			disk := lun
			if carried != "" {
				disk.FSType, disk.UUID = "LVM2_member", carried
			}
			return json.Marshal(map[string]any{"blockdevices": []initializationBlock{disk}})
		case "pvs":
			return []byte("  " + carried + "|" + pvGroup + "\n"), nil
		case "pvremove":
			writes = append(writes, name+" "+strings.Join(args, " "))
			carried = ""
			return nil, nil
		case "udevadm":
			return nil, nil
		}
		t.Fatalf("unexpected native command %s %v", name, args)
		return nil, nil
	})
	if err := e.AbandonISCSIInitialization(context.Background(), "initialize-1"); err == nil || len(writes) != 0 {
		t.Fatalf("abandoned while the LUN carries the recorded volume group: %v %q", err, writes)
	}
	intent := iscsiInitializationIntent{SizeBytes: 1 << 40, UUID: initializationUUID(js[0].AppliedStorage.Source.ISCSI)}
	carried = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-000000" // older LVM metadata the wipe never reached
	if err := proveInitializationAbsent(context.Background(), *js[0].AppliedStorage, intent, true); err != nil || len(writes) != 0 {
		t.Fatalf("older metadata: %v %q", err, writes)
	}
	// pvcreate finished, vgcreate did not.
	carried, pvGroup = sharedLVMPhysicalVolumeUUID(vg), ""
	if err := e.AbandonISCSIInitialization(context.Background(), "initialize-1"); err != nil {
		t.Fatal(err)
	}
	if len(writes) != 1 || writes[0] != "pvremove --config global/use_lvmlockd=0 /dev/sdz" {
		t.Fatalf("orphan physical volume removal = %q", writes)
	}
	js, _ = e.journals()
	if js[0].Stage != "abandoned" || js[0].Result.Status != "failed" {
		t.Fatalf("abandoned journal = %+v", js[0])
	}
}

// A preparation that wrote the physical volume and then failed at vgcreate leaves the lockspace,
// logs out and deletes the node it created, so no session is up when the operator abandons.
// Abandon logs in for its proof alone, removes Core's orphan physical volume, and then logs out
// and deletes the node again without ever setting node.startup.
func TestSharedLVMAbandonLogsInAfterThePreparationLoggedOut(t *testing.T) {
	setForTest(t, &sharedLVMTool, func(name string) (string, error) { return "/usr/sbin/" + name, nil })
	setForTest(t, &iscsiNodeRoot, t.TempDir())
	setForTest(t, &iscsiOwnerRoot, t.TempDir())
	setForTest(t, &sanlockRuntimeRoot, t.TempDir())
	isolateLibvirtRestart(t)
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	wwid := "3600508b400105e210000900000490000"
	command := protocol.Command{OperationID: "initialize-1", Kind: "storage-register",
		Storage: &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "SAN", Kind: protocol.StorageKindISCSI,
			Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-01.test:shared", LUN: 1, WWID: wwid, Mode: protocol.ISCSIModeSharedLVM}}},
		StorageInitialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + wwid}}
	_, lun := initializationFixture(t)
	device := filepath.Join(t.TempDir(), "disk")
	if err := os.WriteFile(device, nil, 0600); err != nil {
		t.Fatal(err)
	}
	setForTest(t, &initializeISCSIOpen, func(string, string) (*os.File, error) { return os.Open(device) })
	setForTest(t, &initializeISCSIHolders, func(string) ([]os.DirEntry, error) { return nil, nil })
	setForTest(t, &initializationDeviceNumber, func(string) (string, error) { return lun.MajorMinor, nil })
	node := iscsiNodePath(command.Storage.Source.ISCSI)
	loggedIn, pv := false, ""
	var calls []string
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		switch {
		case name == "iscsiadm" && slices.Contains(args, "session"):
			if !loggedIn {
				return nil, iscsiNoSessionTestError(t)
			}
			return []byte(initializationSession), nil
		case name == "iscsiadm" && slices.Contains(args, "new"):
			if err := os.MkdirAll(filepath.Dir(node), 0700); err != nil {
				return nil, err
			}
			return nil, os.WriteFile(node, []byte("node.startup = manual\n"), 0600)
		case name == "iscsiadm" && slices.Contains(args, "delete"):
			return nil, os.Remove(node)
		case name == "iscsiadm" && slices.Contains(args, "--login"):
			loggedIn = true
		case name == "iscsiadm" && slices.Contains(args, "--logout"):
			loggedIn = false
		case name == "lsblk":
			devices := []initializationBlock{}
			if loggedIn {
				disk := lun
				if pv != "" {
					disk.FSType, disk.UUID = "LVM2_member", pv
				}
				devices = append(devices, disk)
			}
			return json.Marshal(map[string]any{"blockdevices": devices})
		case name == "pvcreate":
			pv = args[slices.Index(args, "--uuid")+1]
		case name == "vgcreate":
			return nil, errors.New("interrupted")
		case name == "pvs":
			return []byte("  " + pv + "|\n"), nil
		case name == "pvremove":
			pv = ""
		}
		return nil, nil
	})
	if result, err := e.Execute(WithSanlockHostID(context.Background(), 2), command, nil); err != nil || result.Status != "needs_attention" {
		t.Fatalf("failed initialization = %+v, %v", result, err)
	}
	if _, err := os.Stat(node); loggedIn || pv == "" || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the failed preparation must leave its orphan physical volume logged out: pv=%q loggedIn=%v node=%v calls=%q", pv, loggedIn, err, calls)
	}
	calls = nil
	if err := e.AbandonISCSIInitialization(context.Background(), "initialize-1"); err != nil {
		t.Fatalf("abandon without a session: %v calls=%q", err, calls)
	}
	if _, err := os.Stat(node); pv != "" || loggedIn || !errors.Is(err, os.ErrNotExist) ||
		slices.ContainsFunc(calls, func(call string) bool { return strings.Contains(call, "node.startup") }) {
		t.Fatalf("abandon must remove the orphan and leave the target as it found it: pv=%q loggedIn=%v node=%v calls=%q", pv, loggedIn, err, calls)
	}
	js, _ := e.journals()
	if len(js) != 1 || js[0].Stage != "abandoned" || js[0].Result.Status != "failed" {
		t.Fatalf("abandoned journal = %+v", js)
	}
}

func TestSharedLVMUpdateCannotAdoptAnotherVolumeGroup(t *testing.T) {
	for _, change := range []string{"volume-group", "portal", "rename"} {
		t.Run(change, func(t *testing.T) {
			e := NewManaged(filepath.Join(t.TempDir(), "managed"))
			if err := os.MkdirAll(e.stateDir, 0700); err != nil {
				t.Fatal(err)
			}
			current, next := sharedLVMTestRegistration(), sharedLVMTestRegistration()
			current.Name, next.Name = "SAN", "Renamed SAN"
			if change == "volume-group" {
				next.Source.ISCSI.VolumeGroup = "nex_ffffffffffffffffffffffffffffffff"
			}
			if change == "portal" {
				next.Source.ISCSI.Portal = "other-san.example.test"
			}
			if err := e.save(managedJournal{Command: protocol.Command{OperationID: "register-1", Kind: "storage-register", Storage: &current}, Result: protocol.Result{OperationID: "register-1", Status: "succeeded"}}); err != nil {
				t.Fatal(err)
			}
			setForTest(t, &nativeRun, func(context.Context, string, ...string) ([]byte, error) {
				t.Fatal("shared LVM metadata update must not touch native storage")
				return nil, nil
			})
			result, err := e.Execute(context.Background(), protocol.Command{OperationID: "update-1", Kind: "storage-update",
				StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "update", RepositoryID: current.ID, ClusterID: current.ClusterID, HostID: current.HostID, ExpectedGeneration: 1, Registration: &next}}, nil)
			if err != nil || (result.Status == "succeeded") != (change == "rename") {
				t.Fatalf("update %s = %+v, %v", change, result, err)
			}
			js, err := e.journals()
			if err != nil {
				t.Fatal(err)
			}
			got, err := managedStorage(js, current.ID)
			if err != nil || storageSourceChanged(got, current) || (change != "rename" && got.Generation != current.Generation) {
				t.Fatalf("refused update changed durable storage: %+v, %v", got, err)
			}
		})
	}
}

func TestTimedOutSharedLVMLockstartRetainsSessionUntilStopped(t *testing.T) {
	for _, stopFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "stopped", true: "uncertain"}[stopFails], func(t *testing.T) {
			setForTest(t, &iscsiNodeRoot, t.TempDir())
			setForTest(t, &iscsiOwnerRoot, t.TempDir())
			setForTest(t, &sanlockRuntimeRoot, t.TempDir())
			isolateLibvirtRestart(t)
			s := sharedLVMTestRegistration()
			h := newSharedLVMHost()
			h.lockspace = ""
			loggedIn, starting, stopped := false, false, false
			setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
				switch {
				case name == "iscsiadm" && slices.Contains(args, "session"):
					if !loggedIn {
						return nil, iscsiNoSessionTestError(t)
					}
				case name == "iscsiadm" && slices.Contains(args, "new"):
					node := iscsiNodePath(s.Source.ISCSI)
					if err := os.MkdirAll(filepath.Dir(node), 0700); err != nil {
						return nil, err
					}
					return nil, os.WriteFile(node, []byte("node.startup = manual\n"), 0600)
				case name == "iscsiadm" && slices.Contains(args, "--login"):
					loggedIn = true
				case name == "vgchange" && slices.Contains(args, "--lockstart"):
					starting = true
					return nil, context.DeadlineExceeded
				case name == "lvmlockctl" && starting:
					// The queued start has not appeared in lvmlockd's dump yet.
					return nil, nil
				case name == "vgchange" && slices.Contains(args, "--lockstop"):
					h.lockspace = newSharedLVMHost().lockspace // it appears after timeout
					if stopFails {
						return nil, errors.New("lockspace is still starting")
					}
					h.lockspace, starting, stopped = "", false, true
				case name == "iscsiadm" && slices.Contains(args, "--logout"):
					if !stopped || h.lockspace != "" {
						t.Fatal("LUN disconnected before the queued lockspace was stopped")
					}
					loggedIn = false
				case name == "iscsiadm" && slices.Contains(args, "delete"):
					return nil, os.Remove(iscsiNodePath(s.Source.ISCSI))
				}
				return h.run(ctx, name, args...)
			})
			_, err := prepareISCSI(WithSanlockHostID(context.Background(), 2), s)
			if !errors.Is(err, ErrStorageRollbackUncertain) || loggedIn != stopFails {
				t.Fatalf("stopFails=%v session=%v err=%v", stopFails, loggedIn, err)
			}
			if stopFails {
				if _, err := os.Stat(iscsiNodePath(s.Source.ISCSI)); err != nil || !nexISCSIOwner(context.Background(), s.Source.ISCSI) {
					t.Fatalf("uncertain lockspace lost its durable node ownership: %v", err)
				}
			}
		})
	}
}
