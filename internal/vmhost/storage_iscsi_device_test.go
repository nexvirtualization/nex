// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func initializationTestRegistration() protocol.StorageRegistration {
	return protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", Generation: 1, Kind: protocol.StorageKindISCSI,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-01.test:shared", LUN: 1, WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: testVolumeGroup}}}
}

const initializationSession = `Target: iqn.2026-01.test:shared (non-flash)
Current Portal: san.example.test:3260,1
Persistent Portal: san.example.test:3260,1
Iface Transport: tcp
SID: 7
iSCSI Connection State: LOGGED IN
iSCSI Session State: LOGGED_IN
Internal iscsid Session State: NO CHANGE
Host Number: 4 State: running
scsi4 Channel 00 Id 0 Lun: 1
Attached scsi disk sdz State: running
`

func initializationFixture(t *testing.T) (iscsiInitializationIntent, initializationBlock) {
	t.Helper()
	ro := false
	return iscsiInitializationIntent{SizeBytes: 1 << 40, UUID: "12345678-1234-1234-1234-123456789abc"}, initializationBlock{Path: "/dev/sdz", MajorMinor: "65:144", Type: "disk", HCTL: "4:0:0:1", WWN: "3600508b400105e210000900000490000", Size: 1 << 40, RO: &ro, Mountpoints: []string{""}}
}

func TestInitializationDeviceBindsSessionAndIdentity(t *testing.T) {
	for _, name := range []string{"valid", "wrong-session-target", "wrong-session-portal", "wrong-session-lun", "wrong-hctl", "wrong-wwid", "wrong-size", "readonly", "unknown-readonly", "unknown-mounts", "duplicate-path", "partition", "session-error", "lsblk-error", "malformed-json"} {
		t.Run(name, func(t *testing.T) {
			intent, b := initializationFixture(t)
			session := initializationSession
			switch name {
			case "wrong-session-target":
				session = strings.ReplaceAll(session, "iqn.2026-01.test:shared", "iqn.2026-01.test:other")
			case "wrong-session-portal":
				session = strings.ReplaceAll(session, "san.example.test", "other.example.test")
			case "wrong-session-lun":
				session = strings.ReplaceAll(session, "Lun: 1", "Lun: 2")
			case "wrong-hctl":
				b.HCTL = "5:00:0:1"
			case "wrong-wwid":
				b.WWN = "different"
			case "wrong-size":
				b.Size--
			case "readonly":
				*b.RO = true
			case "unknown-readonly":
				b.RO = nil
			case "unknown-mounts":
				b.Mountpoints = nil
			case "partition":
				b.Type = "part"
			}
			blocks := []initializationBlock{b}
			if name == "duplicate-path" {
				blocks = append(blocks, b)
			}
			raw, _ := json.Marshal(map[string]any{"blockdevices": blocks})
			setForTest(t, &nativeRun, func(_ context.Context, command string, args ...string) ([]byte, error) {
				if command == "iscsiadm" {
					if name == "session-error" {
						return nil, errors.New("probe failed")
					}
					return []byte(session), nil
				}
				if command == "lsblk" {
					if name == "lsblk-error" {
						return nil, errors.New("probe failed")
					}
					if name == "malformed-json" {
						return []byte(`{}`), nil
					}
					return raw, nil
				}
				t.Fatalf("unexpected command %s", command)
				return nil, nil
			})
			got, err := initializationDevice(context.Background(), initializationTestRegistration(), intent)
			if name == "valid" {
				if err != nil || got.Path != "/dev/sdz" {
					t.Fatalf("valid identity: %+v %v", got, err)
				}
			} else if err == nil {
				t.Fatal("unsafe identity accepted")
			}
		})
	}
}

func TestInitializationWaitsOnlyForMissingDeviceIdentity(t *testing.T) {
	for _, change := range []string{"late-wwid", "never-arrives", "cancelled", "wrong-wwid", "wrong-size", "readonly"} {
		t.Run(change, func(t *testing.T) {
			i, b := initializationFixture(t)
			reads := 0
			setForTest(t, &nativeRun, func(_ context.Context, name string, _ ...string) ([]byte, error) {
				if name == "iscsiadm" {
					return []byte(initializationSession), nil
				}
				if name != "lsblk" {
					t.Fatalf("unexpected command %s", name)
				}
				reads++
				got := b
				switch change {
				case "late-wwid":
					if reads == 1 {
						got.WWN = ""
					}
				case "never-arrives":
					got.WWN = ""
				case "wrong-wwid":
					got.WWN = "different"
				case "wrong-size":
					got.WWN = ""
					got.Size--
				case "readonly":
					got.WWN = ""
					value := true
					got.RO = &value
				}
				return json.Marshal(map[string]any{"blockdevices": []initializationBlock{got}})
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if change == "cancelled" {
				cancel()
			}
			_, err := waitInitializationDevice(ctx, initializationTestRegistration(), i)
			if change == "late-wwid" {
				if err != nil || reads != 2 {
					t.Fatalf("identity appearance: reads=%d err=%v", reads, err)
				}
			} else if change == "never-arrives" {
				if !errors.Is(err, errInitializationDevicePending) || reads != 12 {
					t.Fatalf("unbounded identity wait: reads=%d err=%v", reads, err)
				}
			} else if change == "cancelled" {
				if !errors.Is(err, context.Canceled) || reads != 0 {
					t.Fatalf("cancelled wait inspected storage: reads=%d err=%v", reads, err)
				}
			} else if err == nil || reads != 1 {
				t.Fatalf("changed identity was retried: reads=%d err=%v", reads, err)
			}
		})
	}
}

// Existing contents are erased by the operator's confirmed initialization; only local use refuses.
func TestInitializationRefusesOnlyALUNInUse(t *testing.T) {
	for _, name := range []string{"blank", "filesystem", "partitioned", "mounted", "swap", "mounted-partition", "unknown-partition", "holders", "partition-holder", "holder-error", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			_, b := initializationFixture(t)
			ro := false
			part := initializationBlock{Path: "/dev/sdz1", Type: "part", RO: &ro, Mountpoints: []string{""}, FSType: "xfs", UUID: "aaaaaaaa-1111-4111-8111-111111111111"}
			switch name {
			case "filesystem":
				b.FSType, b.UUID = "ext4", "aaaaaaaa-1111-4111-8111-111111111111"
			case "partitioned", "partition-holder":
				b.PTType, b.Children = "gpt", []initializationBlock{part}
			case "mounted":
				b.Mountpoints = []string{"/mnt/storage"}
			case "swap":
				b.Mountpoints = []string{"[SWAP]"}
			case "mounted-partition":
				part.Mountpoints = []string{"/mnt/storage"}
				b.PTType, b.Children = "gpt", []initializationBlock{part}
			case "unknown-partition":
				part.Mountpoints = nil
				b.PTType, b.Children = "gpt", []initializationBlock{part}
			}
			setForTest(t, &initializeISCSIHolders, func(path string) ([]os.DirEntry, error) {
				if name == "holder-error" {
					return nil, errors.New("unknown")
				}
				if name == "holders" || name == "partition-holder" && strings.Contains(path, "sdz1") {
					return []os.DirEntry{nil}, nil
				}
				return nil, nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if name == "cancelled" {
				cancel()
			}
			err := initializationUnused(ctx, b)
			if allowed := name == "blank" || name == "filesystem" || name == "partitioned"; allowed != (err == nil) {
				t.Fatalf("%s: err=%v", name, err)
			}
		})
	}
}

func TestInitializationRefusesOrdinaryFile(t *testing.T) {
	path := t.TempDir() + "/device"
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if f, err := openInitializationDevice(path, "0:0"); err == nil {
		f.Close()
		t.Fatal("regular file accepted as LUN")
	}
}
