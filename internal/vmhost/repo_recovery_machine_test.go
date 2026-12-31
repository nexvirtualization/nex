// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestMachineIdentityIsOfTheHardware(t *testing.T) {
	sys := t.TempDir()
	put := func(name, content string) {
		t.Helper()
		file := filepath.Join(sys, name)
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("class/dmi/id/product_uuid", "03000200-0400-0500-0006-000700080009")
	put("class/net/br0/address", "02:00:00:00:00:99")
	if got := machineIdentityUnder(sys); got != "" {
		t.Fatalf("a board with no network port has the identity %q", got)
	}
	put("class/net/eth0/device/vendor", "0x8086")
	put("class/net/eth0/addr_assign_type", "0")
	put("class/net/eth0/address", "02:00:00:00:00:01")
	first := machineIdentityUnder(sys)
	if len(first) != 32 {
		t.Fatalf("identity = %q", first)
	}
	// A bond gives its ports one address; the port still has its own.
	put("class/net/eth0/addr_assign_type", "3")
	put("class/net/eth0/address", "02:00:00:00:00:77")
	put("class/net/eth0/bonding_slave/perm_hwaddr", "02:00:00:00:00:01")
	if got := machineIdentityUnder(sys); got != first {
		t.Fatalf("a bond changed the identity to %q", got)
	}
	put("class/net/eth0/bonding_slave/perm_hwaddr", "02:00:00:00:00:02")
	if got := machineIdentityUnder(sys); got == first || got == "" {
		t.Fatalf("another machine with the same board UUID has the identity %q", got)
	}
}

const testMachine = "0123456789abcdef0123456789abcdef"

func setMachine(t *testing.T, machine string) {
	t.Helper()
	setForTest(t, &MachineIdentity, func() string { return machine })
}

// Reinstalling a host gives it another ZFS host ID, so its own pool looks like another system's. Only
// the hardware left on the pool, under the host ID of its last import, imports it without a
// confirmation; the same host name never does.
func TestZFSImportOfThisMachinesOwnPoolNeedsNoConfirmation(t *testing.T) {
	const label = "        hostid: 439041101\n        hostname: 'old-node'\n        comment: '%'\n" // 439041101 is 1a2b3c4d.
	own := zfsMachineComment(0x1a2b3c4d, testMachine)
	if len(own) > 32 {
		t.Fatalf("comment %q is too long for a pool", own)
	}
	for _, test := range []struct {
		name, comment string
		imports       bool
	}{
		{"this machine", own, true},
		{"another machine", zfsMachineComment(0x1a2b3c4d, "ff"+testMachine[2:]), false},
		{"imported by another system since", zfsMachineComment(0x99, testMachine), false},
		{"no comment", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newHostImportLab(t)
			setMachine(t, testMachine)
			l.zdb = strings.Replace(label, "%", test.comment, 1)
			l.writeRecord(protocol.StorageKindZFS, "repo-zfs")
			r := l.execute(context.Background(), l.zfsImport("import-1", false))
			if test.imports != (r.Status == "succeeded") || test.imports != l.poolOn {
				t.Fatalf("import = %+v, pool imported %v", r, l.poolOn)
			}
			if !test.imports && r.Error != "This pool was last used by host old-node. Confirm that host is powered off, then import again." {
				t.Fatalf("refusal = %q", r.Error)
			}
		})
	}
	t.Run("claimed by another host", func(t *testing.T) {
		l := newHostImportLab(t)
		setMachine(t, testMachine)
		l.zdb = strings.Replace(label, "%", own, 1)
		l.writeRecord(protocol.StorageKindZFS, "repo-zfs")
		ctx := WithStorageImportClaim(context.Background(), func(context.Context, string, protocol.StorageIdentity) error { return os.ErrPermission })
		if r := l.execute(ctx, l.zfsImport("import-1", false)); r.Status != "failed" || l.poolOn {
			t.Fatalf("import of a pool another host claims = %+v, pool imported %v", r, l.poolOn)
		}
	})
	t.Run("same name", func(t *testing.T) {
		l := newHostImportLab(t)
		setMachine(t, testMachine)
		name, err := os.Hostname()
		if err != nil {
			t.Fatal(err)
		}
		l.lastNode = name
		r := l.execute(context.Background(), l.zfsImport("import-1", false))
		if want := "This pool was last used by another installation named " + name + ". Confirm that host is powered off, then import again."; r.Error != want {
			t.Fatalf("refusal = %q, want %q", r.Error, want)
		}
	})
}

func TestRecordWriteLeavesTheMachineOnThePool(t *testing.T) {
	setMachine(t, testMachine)
	hostID := filepath.Join(t.TempDir(), "hostid")
	setForTest(t, &zfsHostID, hostID)
	if err := os.WriteFile(hostID, []byte{0x4d, 0x3c, 0x2b, 0x1a}, 0600); err != nil {
		t.Fatal(err)
	}
	held, set := "-", ""
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name + " " + args[0] {
		case "zfs list":
			return []byte("tank/vms\n"), nil
		case "zpool get":
			return []byte(held + "\n"), nil
		case "zpool set":
			set = args[1] + " " + args[2]
			return nil, nil
		}
		t.Fatalf("unexpected command %s %q", name, args)
		return nil, nil
	})
	want := zfsMachineComment(0x1a2b3c4d, testMachine)
	for comment, sets := range map[string]bool{"-": true, "nex 00000099 fedcba9876543210fed": true, want: false, "offsite pool, keep": false, "nex backup pool": false, "nex 00000099 fedcba9876543210fed, offsite": false} {
		held, set = comment, ""
		markZFSPoolMachine(context.Background(), "/tank/vms")
		if sets != (set == "comment="+want+" tank") || !sets && set != "" {
			t.Fatalf("over the comment %q Core ran set %q", comment, set)
		}
	}
}

// Registering a pool or dataset that is not there showed the raw command failure.
func TestZFSProbeSaysPlainlyWhatIsMissing(t *testing.T) {
	setForTest(t, &nativeRun, func(context.Context, string, ...string) ([]byte, error) {
		return nil, &commandError{message: "zfs failed: exit status 1: cannot open 'tank/vms': dataset does not exist", stderr: "cannot open 'tank/vms': dataset does not exist"}
	})
	for pools, want := range map[string]string{
		"rpool\n":       "Pool tank is not imported on this host. Use Import existing data to add it, or check the pool name.",
		"rpool\ntank\n": "Pool tank has no dataset tank/vms. Check the dataset name.",
	} {
		setForTest(t, &zfsProvisionRun, func(context.Context, string, ...string) ([]byte, error) { return []byte(pools), nil })
		if _, _, _, _, _, _, err := zfsProbe(context.Background(), "tank", "tank/vms"); err == nil || err.Error() != want {
			t.Fatalf("zfsProbe() = %v, want %q", err, want)
		}
	}
}

// An import says what the storage held before Core wrote its own record there.
func TestStorageImportReportsWhatItFound(t *testing.T) {
	for _, held := range []bool{true, false} {
		l := newFileImportLab(t)
		want := protocol.StorageImportFound{Record: protocol.StorageImportRecordNone}
		if held {
			l.writeRecord(nil)
			want = protocol.StorageImportFound{Record: protocol.StorageImportRecordFound, VMs: 1}
		}
		if r := l.execute(l.command("import-1")); r.Status != "succeeded" {
			t.Fatalf("import = %+v", r)
		}
		if got := l.repositories()[0].ImportFound; got == nil || *got != want {
			t.Fatalf("with a record %v the import found %+v, want %+v", held, got, want)
		}
	}
}
