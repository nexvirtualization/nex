// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// The degraded and resilvering fixtures capture OpenZFS 2.3.9 zpool status --json
// for a mirror with one member offline and a resilver in progress. No idle capture
// was available, so the idle fixture omits status, action, scan_stats and each
// vdev's scan_processed from the same pool's output.
func TestDecodeZFSPoolStatus(t *testing.T) {
	for _, tc := range []struct {
		file, state, scan, scanState string
		offline                      string
	}{
		{file: "zpool-status-idle-derived.json", state: "ONLINE"},
		{file: "zpool-status-degraded.json", state: "DEGRADED", offline: "/root/fx/a.img"},
		{file: "zpool-status-resilvering.json", state: "ONLINE", scan: "RESILVER", scanState: "SCANNING"},
	} {
		out, err := os.ReadFile("testdata/" + tc.file)
		if err != nil {
			t.Fatal(err)
		}
		status := decodeZFSPoolStatus(out, "fixturepool")
		if status == nil {
			t.Fatalf("%s: no pool detail decoded", tc.file)
		}
		if status.Name != "fixturepool" || status.State != tc.state {
			t.Fatalf("%s: pool %q state %q", tc.file, status.Name, status.State)
		}
		if len(status.Devices) != 2 {
			t.Fatalf("%s: leaf devices = %#v", tc.file, status.Devices)
		}
		for _, d := range status.Devices {
			if d.Path == "" || d.State == "" || d.ReadErrors != "0" || d.WriteErrors != "0" || d.ChecksumErrors != "0" {
				t.Fatalf("%s: device %#v", tc.file, d)
			}
		}
		if tc.offline != "" {
			if status.Devices[0].Path != tc.offline || status.Devices[0].State != "OFFLINE" || status.Devices[1].State != "ONLINE" {
				t.Fatalf("%s: offlined leaf not reported: %#v", tc.file, status.Devices)
			}
			if !strings.Contains(status.Status, "taken offline") || !strings.Contains(status.Action, "zpool online") {
				t.Fatalf("%s: status %q action %q", tc.file, status.Status, status.Action)
			}
			if strings.ContainsAny(status.Status, "\n\t") {
				t.Fatalf("%s: unwrapped status sentence %q", tc.file, status.Status)
			}
		}
		if tc.scan == "" {
			continue
		}
		if status.Scan == nil || status.Scan.Function != tc.scan || status.Scan.State != tc.scanState || status.Scan.ToExamine == "" || status.Scan.Examined == "" {
			t.Fatalf("%s: scan = %#v", tc.file, status.Scan)
		}
	}
	if decodeZFSPoolStatus([]byte(`{"pools":{"other":{"state":"ONLINE"}}}`), "fixturepool") != nil {
		t.Fatal("decoded detail for a pool the output does not describe")
	}
	if decodeZFSPoolStatus([]byte("not json"), "fixturepool") != nil {
		t.Fatal("decoded detail from invalid output")
	}
}

// zpool-status-scrub-clean.json, -repaired and -damaged and zpool-status-scrubbing.json are captured
// from OpenZFS 2.3.9 in a disposable guest: scrubs of file-backed pools with nothing wrong, with one
// side of a mirror overwritten, with a single disk overwritten, and one still running. They were read
// with TZ=UTC as Core reads them; the guest's own zone was Australia/Sydney. ZFS calls every one of
// these pools ONLINE.
func TestZFSPoolStatusReportsWhatAScrubFound(t *testing.T) {
	old := nativeRunEnv
	defer func() { nativeRunEnv = old }()
	for _, tc := range []struct {
		file, pool string
		attention  bool
		dataErrors string
		scan       protocol.ZFSPoolScan
	}{
		{file: "scrub-clean", pool: "fixturepool", dataErrors: "0", scan: protocol.ZFSPoolScan{StartTime: "2026-11-08T03:00:36Z", State: "FINISHED", EndTime: "2026-11-08T03:00:36Z", Processed: "0B", Errors: "0"}},
		{file: "scrub-repaired", pool: "fixturepool", attention: true, dataErrors: "0", scan: protocol.ZFSPoolScan{StartTime: "2026-11-08T03:00:41Z", State: "FINISHED", EndTime: "2026-11-08T03:00:42Z", Processed: "256K", Errors: "0"}},
		{file: "scrub-damaged", pool: "solo", attention: true, dataErrors: "3", scan: protocol.ZFSPoolScan{StartTime: "2026-11-08T03:00:48Z", State: "FINISHED", EndTime: "2026-11-08T03:00:48Z", Processed: "0B", Errors: "3"}},
		{file: "scrubbing", pool: "fixturepool", dataErrors: "0", scan: protocol.ZFSPoolScan{StartTime: "2026-11-09T03:00:33Z", State: "SCANNING", Processed: "0B", Errors: "0"}},
	} {
		out, err := os.ReadFile("testdata/zpool-status-" + tc.file + ".json")
		if err != nil {
			t.Fatal(err)
		}
		nativeRunEnv = func(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
			if !slices.Equal(env, []string{"TZ=UTC"}) {
				t.Fatalf("unexpected env: %q", env)
			}
			if command := name + " " + strings.Join(args, " "); command != "zpool status --json "+tc.pool {
				t.Fatalf("unexpected native command: %q", command)
			}
			return out, nil
		}
		status := zfsPoolStatus(context.Background(), tc.pool)
		if status == nil || status.Scan == nil || status.State != "ONLINE" || status.NeedsAttention != tc.attention || status.DataErrors != tc.dataErrors {
			t.Fatalf("%s: status = %#v", tc.file, status)
		}
		got := protocol.ZFSPoolScan{State: status.Scan.State, StartTime: status.Scan.StartTime, EndTime: status.Scan.EndTime, Processed: status.Scan.Processed, Errors: status.Scan.Errors}
		if status.Scan.Function != "SCRUB" || got != tc.scan {
			t.Fatalf("%s: scan = %#v", tc.file, status.Scan)
		}
	}
}

// The errors of a device outside the data vdevs count too, and so does a pool that lost a disk.
func TestZFSPoolNeedsAttention(t *testing.T) {
	for raw, want := range map[string]bool{
		`{"state":"ONLINE","status":"Some supported features are not enabled on the pool."}`: false,
		`{"state":"DEGRADED"}`: true,
		`{"state":"ONLINE","error_count":"2","vdevs":{"p":{"name":"p","read_errors":"0","write_errors":"0","checksum_errors":"0"}}}`:                                                 true,
		`{"state":"ONLINE","vdevs":{"p":{"name":"p","vdevs":{"/dev/x":{"name":"/dev/x","read_errors":"1"}}}}}`:                                                                       true,
		`{"state":"ONLINE","vdevs":{"logs":{"name":"logs","vdevs":{"/dev/x":{"name":"/dev/x","write_errors":"2"}}}}}`:                                                                true,
		`{"state":"ONLINE","vdevs":{"p":{"name":"p","vdevs":{"/dev/x":{"name":"/dev/x","checksum_errors":"3"}}}}}`:                                                                   true,
		`{"state":"ONLINE","error_count":"-","vdevs":{"p":{"name":"p","read_errors":"-","write_errors":"-","checksum_errors":"-"}}}`:                                                 false,
		`{"state":"ONLINE","scan_stats":{"function":"SCRUB","state":"CANCELED","start_time":"Mon Nov 16 14:25:09 UTC 2026","end_time":"Mon Nov 16 14:30:00 UTC 2026","errors":"0"}}`: false,
	} {
		status := decodeZFSPoolStatus([]byte(`{"pools":{"p":`+raw+`}}`), "p")
		if status == nil || status.NeedsAttention != want {
			t.Fatalf("%s: status = %#v", raw, status)
		}
		if strings.Contains(raw, `"error_count":"-"`) && status.DataErrors != "" {
			t.Fatalf("%s: DataErrors = %q, want empty", raw, status.DataErrors)
		}
		if strings.Contains(raw, `"error_count":"2"`) && status.DataErrors != "2" {
			t.Fatalf("%s: DataErrors = %q, want 2", raw, status.DataErrors)
		}
		if strings.Contains(raw, `"CANCELED"`) {
			if status.Scan == nil || status.Scan.Function != "SCRUB" || status.Scan.State != "CANCELED" || status.Scan.StartTime != "2026-11-16T14:25:09Z" || status.Scan.EndTime != "2026-11-16T14:30:00Z" {
				t.Fatalf("%s: canceled scan = %#v", raw, status.Scan)
			}
		}
	}
}

func TestZFSTimeRequiresUTC(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{in: "Sun Nov  8 03:00:36 UTC 2026", want: "2026-11-08T03:00:36Z"},
		{in: "Mon Nov 16 14:25:09 UTC 2026", want: "2026-11-16T14:25:09Z"},
		{in: "Sun Nov  8 14:00:36 AEDT 2026", want: ""},
		{in: "Sun Nov  8 03:00:36 GMT 2026", want: ""},
		{in: "-", want: ""},
		{in: "", want: ""},
	} {
		if got := zfsTime(tc.in); got != tc.want {
			t.Fatalf("zfsTime(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestZFSPoolStatusRejectsInvalidPoolName(t *testing.T) {
	old := nativeRunEnv
	defer func() { nativeRunEnv = old }()
	nativeRunEnv = func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
		t.Fatalf("unexpected native command for invalid pool: %s %q", name, args)
		return nil, nil
	}
	for _, pool := range []string{"", "-x", "--json", "tank/vms", "bad pool"} {
		if got := zfsPoolStatus(context.Background(), pool); got != nil {
			t.Fatalf("zfsPoolStatus(%q) = %#v, want nil", pool, got)
		}
	}
}

// zpool-status-spare-derived.json is derived from the idle fixture by adding OpenZFS class
// containers (spares + logs) beside the root. Leaves under those containers must not appear
// in the replaceable device list, and empty name/state leaves are dropped.
func TestDecodeZFSPoolStatusIgnoresClassContainersAndEmptyLeaves(t *testing.T) {
	out, err := os.ReadFile("testdata/zpool-status-spare-derived.json")
	if err != nil {
		t.Fatal(err)
	}
	status := decodeZFSPoolStatus(out, "fixturepool")
	if status == nil || len(status.Devices) != 2 {
		t.Fatalf("spare fixture decoded as %#v", status)
	}
	for _, d := range status.Devices {
		if d.Parent != "" || d.State == "AVAIL" || strings.Contains(d.Path, "spare") {
			t.Fatalf("class-container leaf leaked into devices: %#v", status.Devices)
		}
		if d.Name == "" || d.State == "" {
			t.Fatalf("empty leaf kept: %#v", d)
		}
	}
}

// A replacing-0 vdev keeps parent=replacing on both the failed and replacement leaves so
// Core and the UI can refuse a nested replace before wipefs.
func TestDecodeZFSPoolStatusMarksReplacingLeaves(t *testing.T) {
	out, err := os.ReadFile("testdata/zpool-status-replacing-derived.json")
	if err != nil {
		t.Fatal(err)
	}
	status := decodeZFSPoolStatus(out, "fixturepool")
	if status == nil || len(status.Devices) != 3 {
		t.Fatalf("replacing fixture decoded as %#v", status)
	}
	var replacing, plain int
	for _, d := range status.Devices {
		switch d.Parent {
		case "replacing":
			replacing++
		case "":
			plain++
		default:
			t.Fatalf("unexpected parent %q on %#v", d.Parent, d)
		}
	}
	if replacing != 2 || plain != 1 {
		t.Fatalf("parent markers = replacing:%d plain:%d in %#v", replacing, plain, status.Devices)
	}
}

// A mirror that lost one member keeps serving its VMs: it must stay readable, writable and
// acceptable to placement, with the failed device named in the pool detail.
func TestInspectZFSHealthMapping(t *testing.T) {
	degraded, err := os.ReadFile("testdata/zpool-status-degraded.json")
	if err != nil {
		t.Fatal(err)
	}
	// A root-owned, non-writable ancestor is what Core demands of a repository mountpoint.
	const mount = "/usr/share"
	for _, tc := range []struct{ health, status string }{
		{health: "ONLINE", status: "healthy"},
		{health: "DEGRADED", status: "degraded"},
		{health: "FAULTED"},
		{health: "SUSPENDED"},
		{health: "UNAVAIL"},
		{health: "REMOVED"},
	} {
		old, oldEnv := nativeRun, nativeRunEnv
		nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
			switch name + " " + args[0] {
			case "zfs get":
				return []byte("99\n4096\nyes\n" + mount + "\n"), nil
			case "zpool get":
				return []byte("42\n"), nil
			case "zpool list":
				return []byte(tc.health + "\n"), nil
			case "findmnt --noheadings":
				return []byte("fixturepool/vms zfs\n"), nil
			}
			t.Fatalf("unexpected native command: %q %q", name, args)
			return nil, nil
		}
		nativeRunEnv = func(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
			if slices.Equal(env, []string{"TZ=UTC"}) && name == "zpool" && len(args) == 3 && args[0] == "status" && args[1] == "--json" && args[2] == "fixturepool" {
				return degraded, nil
			}
			t.Fatalf("unexpected native env command: %q %q %q", env, name, args)
			return nil, nil
		}
		s := protocol.StorageRegistration{Source: protocol.StorageSource{ZFS: &protocol.ZFSStorageSource{Pool: "fixturepool", Dataset: "vms", MountPath: mount}}}
		a, err := inspectZFS(context.Background(), s)
		nativeRun, nativeRunEnv = old, oldEnv
		if tc.status == "" {
			if err == nil {
				t.Fatalf("inspectZFS accepted pool health %s", tc.health)
			}
			continue
		}
		if err != nil {
			t.Fatalf("inspectZFS(%s): %v", tc.health, err)
		}
		if a.Health != tc.status || a.ReadOnly || !storageServesData(a.Health) {
			t.Fatalf("inspectZFS(%s) health = %q readonly = %v", tc.health, a.Health, a.ReadOnly)
		}
		if a.ZFSPool == nil || a.ZFSPool.Devices[0].State != "OFFLINE" {
			t.Fatalf("inspectZFS(%s) pool detail = %#v", tc.health, a.ZFSPool)
		}
		if reported := observedStorageAccess(a, time.Now().UTC()); reported.Status != tc.status || !reported.Readable || !reported.Writable || reported.ZFSPool != a.ZFSPool {
			t.Fatalf("observedStorageAccess(%s) = %#v", tc.health, reported)
		}
	}
	if storageServesData("FAULTED") || storageServesData("unavailable") {
		t.Fatal("a pool that cannot serve data was accepted")
	}
}
