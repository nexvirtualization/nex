// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// manifestTestLVM fakes the volume group's LVM commands and stands a file in for the manifest
// volume's device node.
func manifestTestLVM(t *testing.T) (calls *[]string, volumes map[string]bool, device string) {
	t.Helper()
	volumes = map[string]bool{}
	calls = fakeLVM(t, volumes)
	device = filepath.Join(t.TempDir(), "nex_manifest")
	setForTest(t, &openVolume, func(path string, flag int) (*os.File, error) {
		if path != lvmVolumePath(lvmTestVG, SharedLVMManifestVolume) {
			t.Fatalf("opened %s, not the manifest volume", path)
		}
		return os.OpenFile(device, flag|os.O_CREATE, 0600)
	})
	return calls, volumes, device
}

func manifestTestManifest(written time.Time) SharedLVMManifest {
	vm := managedTestVM()
	vm.Disks[0].StorageID = "repo-1"
	repo := SharedLVMManifestRepository{ID: "repo-1", Name: "SAN", Generation: 3, VolumeGroup: lvmTestVG, VolumeGroupUUID: testVolumeGroupUUID}
	return SharedLVMManifest{Format: SharedLVMManifestFormatCompact, ClusterID: "cluster-1", WrittenAt: written, Repository: repo,
		Networks: []SharedLVMManifestNetwork{{ID: "net-1", Name: "LAN", Kind: "bridge", Source: "br0"}},
		VMs: []SharedLVMManifestVM{{Spec: vm, Layout: MigrationLayout{Spec: vm, Disks: []string{lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0))}},
			Repositories: []SharedLVMManifestRepository{repo}, LastHostHostname: "node1"}},
	}
}

func sameManifest(t *testing.T, got *SharedLVMManifest, want SharedLVMManifest) {
	t.Helper()
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(want)
	if got == nil || string(a) != string(b) {
		t.Fatalf("manifest = %s, want %s", a, b)
	}
}

func lastManifestCall(t *testing.T, calls []string, volumes map[string]bool) {
	t.Helper()
	if len(calls) == 0 || calls[len(calls)-1] != "lvchange --activate n "+lvmTestVG+"/"+SharedLVMManifestVolume || volumes[SharedLVMManifestVolume] {
		t.Fatalf("the manifest volume was left active: %v", calls)
	}
}

func TestSharedLVMManifestRoundTripsThroughAlternatingSlots(t *testing.T) {
	calls, volumes, _ := manifestTestLVM(t)
	ctx := context.Background()
	if m, err := ReadSharedLVMManifest(ctx, lvmTestVG); m != nil || err != nil {
		t.Fatalf("a volume group without a manifest volume = %v, %v", m, err)
	}
	for _, call := range *calls {
		if call != "lvs --noheadings --binary --separator | -o lv_name,lv_active_locally "+lvmTestVG {
			t.Fatalf("reading an absent manifest ran %q", call)
		}
	}
	first := manifestTestManifest(time.Date(2026, 10, 22, 8, 0, 0, 0, time.UTC))
	if err := WriteSharedLVMManifest(ctx, lvmTestVG, first); err != nil {
		t.Fatal(err)
	}
	if _, ok := volumes[SharedLVMManifestVolume]; !ok {
		t.Fatal("the first write did not create the manifest volume")
	}
	lastManifestCall(t, *calls, volumes)
	m, err := ReadSharedLVMManifest(ctx, lvmTestVG)
	if err != nil {
		t.Fatal(err)
	}
	sameManifest(t, m, first)
	lastManifestCall(t, *calls, volumes)

	second := manifestTestManifest(first.WrittenAt.Add(time.Hour))
	second.VMs = []SharedLVMManifestVM{}
	if err = WriteSharedLVMManifest(ctx, lvmTestVG, second); err != nil {
		t.Fatal(err)
	}
	m, err = ReadSharedLVMManifest(ctx, lvmTestVG)
	if err != nil {
		t.Fatal(err)
	}
	sameManifest(t, m, second)
	if err = WriteSharedLVMManifest(ctx, "nex_fedcba9876543210fedcba9876543210", second); err == nil {
		t.Fatal("a manifest was written into a volume group it does not name")
	}
}

func TestSharedLVMManifestNetworkProvenanceRoundTrips(t *testing.T) {
	known := time.Date(2026, 10, 24, 8, 0, 0, 0, time.UTC)
	unknown := time.Time{}
	for name, at := range map[string]*time.Time{"legacy": nil, "known": &known, "unknown": &unknown} {
		t.Run(name, func(t *testing.T) {
			manifestTestLVM(t)
			m := manifestTestManifest(known.Add(time.Hour))
			m.Networks[0].RecordedAt = at
			for range 2 {
				if err := WriteSharedLVMManifest(context.Background(), lvmTestVG, m); err != nil {
					t.Fatal(err)
				}
				got, err := ReadSharedLVMManifest(context.Background(), lvmTestVG)
				if err != nil {
					t.Fatal(err)
				}
				sameManifest(t, got, m)
				m.WrittenAt = m.WrittenAt.Add(time.Hour)
			}
		})
	}
}

func TestSharedLVMManifestTornNewestSlotFallsBackToPrevious(t *testing.T) {
	_, _, device := manifestTestLVM(t)
	ctx := context.Background()
	first := manifestTestManifest(time.Date(2026, 10, 22, 8, 0, 0, 0, time.UTC))
	second := manifestTestManifest(first.WrittenAt.Add(time.Hour))
	for _, m := range []SharedLVMManifest{first, second} {
		if err := WriteSharedLVMManifest(ctx, lvmTestVG, m); err != nil {
			t.Fatal(err)
		}
	}
	tear := func(offset int64) {
		f, err := os.OpenFile(device, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		b := make([]byte, 1)
		if _, err = f.ReadAt(b, offset); err != nil {
			t.Fatal(err)
		}
		b[0] ^= 0xff
		if _, err = f.WriteAt(b, offset); err != nil {
			t.Fatal(err)
		}
	}
	// The second write went to slot 1; a torn payload there leaves the first copy.
	tear(sharedLVMManifestSlot + sharedLVMManifestHeader + 10)
	m, err := ReadSharedLVMManifest(ctx, lvmTestVG)
	if err != nil {
		t.Fatal(err)
	}
	sameManifest(t, m, first)
	// The next write replaces the torn slot, not the surviving copy.
	third := manifestTestManifest(second.WrittenAt.Add(time.Hour))
	if err = WriteSharedLVMManifest(ctx, lvmTestVG, third); err != nil {
		t.Fatal(err)
	}
	if m, err = ReadSharedLVMManifest(ctx, lvmTestVG); err != nil {
		t.Fatal(err)
	}
	sameManifest(t, m, third)
	tear(sharedLVMManifestSlot + sharedLVMManifestHeader + 10)
	if m, err = ReadSharedLVMManifest(ctx, lvmTestVG); err != nil {
		t.Fatal(err)
	}
	sameManifest(t, m, first)
	tear(sharedLVMManifestHeader + 10)
	if m, err = ReadSharedLVMManifest(ctx, lvmTestVG); err == nil || m != nil {
		t.Fatalf("a manifest without a valid copy read as %v, %v", m, err)
	}
}

func TestSharedLVMManifestRefusesPayloadOverSlotCapacity(t *testing.T) {
	calls, _, _ := manifestTestLVM(t)
	m := manifestTestManifest(time.Date(2026, 10, 22, 8, 0, 0, 0, time.UTC))
	vm := &m.VMs[0]
	history := &protocol.ClusterVMSnapshotHistory{VMID: vm.Spec.ID, Current: "point-1", Journals: []protocol.ClusterVMSnapshotHistoryItem{}}
	// Roughly 40 MiB of random padding cannot compress into a 32 MiB slot. Each
	// encoded journal remains below the independent 1 MiB history-item limit.
	for i := range 55 {
		b := make([]byte, 740<<10)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		padding := base64.StdEncoding.EncodeToString(b)
		if i == 0 {
			b = []byte("<domainsnapshot><description>" + padding + "</description></domainsnapshot>")
		} else {
			b = []byte(`{"padding":"` + padding + `"}`)
		}
		sum := sha256.Sum256(b)
		item := protocol.ClusterVMSnapshotHistoryItem{ID: fmt.Sprintf("op-%02d", i), SHA256: hex.EncodeToString(sum[:])}
		if i == 0 {
			item.ID = "point-1"
			history.Points = []protocol.ClusterVMSnapshotHistoryItem{item}
		} else {
			history.Journals = append(history.Journals, item)
		}
		vm.SnapshotHistoryItems = append(vm.SnapshotHistoryItems, protocol.ClusterVMSnapshotHistoryBlob{SHA256: item.SHA256, Data: b})
	}
	history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(history.Current, history.Points)
	vm.SnapshotHistory = history
	if err := m.Valid(); err != nil {
		t.Fatal(err)
	}
	if err := WriteSharedLVMManifest(context.Background(), lvmTestVG, m); err == nil || len(*calls) != 0 {
		t.Fatalf("an oversized manifest was written: %v, calls %v", err, *calls)
	}
}

func TestSharedLVMManifestDeactivatesAfterFailedAccess(t *testing.T) {
	calls, volumes, _ := manifestTestLVM(t)
	ctx := context.Background()
	m := manifestTestManifest(time.Date(2026, 10, 22, 8, 0, 0, 0, time.UTC))
	if err := WriteSharedLVMManifest(ctx, lvmTestVG, m); err != nil {
		t.Fatal(err)
	}
	setForTest(t, &openVolume, func(string, int) (*os.File, error) { return nil, errors.New("device node missing") })
	if err := WriteSharedLVMManifest(ctx, lvmTestVG, m); err == nil {
		t.Fatal("a write without a device succeeded")
	}
	lastManifestCall(t, *calls, volumes)
	if _, err := ReadSharedLVMManifest(ctx, lvmTestVG); err == nil {
		t.Fatal("a read without a device succeeded")
	}
	lastManifestCall(t, *calls, volumes)
}

func TestSharedLVMManifestValidRefusesForeignDisksAndMissingHistoryItems(t *testing.T) {
	m := manifestTestManifest(time.Date(2026, 10, 22, 8, 0, 0, 0, time.UTC))
	foreign := manifestTestManifest(m.WrittenAt)
	foreign.VMs[0].Spec.Disks[0].StorageID = "other"
	foreign.VMs[0].Layout.Spec = foreign.VMs[0].Spec
	missing := manifestTestManifest(m.WrittenAt)
	point := protocol.ClusterVMSnapshotHistoryItem{ID: "point-1", SHA256: hex.EncodeToString(make([]byte, 32))}
	missing.VMs[0].SnapshotHistory = &protocol.ClusterVMSnapshotHistory{VMID: m.VMs[0].Spec.ID, Points: []protocol.ClusterVMSnapshotHistoryItem{point}, Journals: []protocol.ClusterVMSnapshotHistoryItem{},
		NativeSHA256: protocol.ClusterVMSnapshotHistoryNativeSHA256("", []protocol.ClusterVMSnapshotHistoryItem{point})}
	if err := m.Valid(); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]SharedLVMManifest{"foreign disk": foreign, "missing history item": missing} {
		if bad.Valid() == nil {
			t.Fatalf("%s: manifest accepted", name)
		}
	}
}

// A first write that stopped after creating the volume and before its header sync leaves a
// volume without the manifest magic. It holds nothing to recover, so it reads as no manifest and
// the master can write it; a slot that carries the magic but no usable copy stays refused.
func TestSharedLVMManifestNeverWrittenVolumeReadsAsNoManifestAndAcceptsAWrite(t *testing.T) {
	_, _, device := manifestTestLVM(t)
	ctx := context.Background()
	m := manifestTestManifest(time.Date(2026, 10, 22, 8, 0, 0, 0, time.UTC))
	if err := WriteSharedLVMManifest(ctx, lvmTestVG, m); err != nil {
		t.Fatal(err)
	}
	clear := func(slot int64) {
		f, err := os.OpenFile(device, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err = f.WriteAt(make([]byte, sharedLVMManifestHeader), slot*sharedLVMManifestSlot); err != nil {
			t.Fatal(err)
		}
	}
	clear(0)
	clear(1)
	if got, err := ReadSharedLVMManifest(ctx, lvmTestVG); got != nil || err != nil {
		t.Fatalf("a volume without a header read as %v, %v", got, err)
	}
	if err := WriteSharedLVMManifest(ctx, lvmTestVG, m); err != nil {
		t.Fatal(err)
	}
	got, err := ReadSharedLVMManifest(ctx, lvmTestVG)
	if err != nil {
		t.Fatal(err)
	}
	sameManifest(t, got, m)
}

func TestSharedLVMManifestValidRefusesLayoutPathsOutsideTheVMsVolumes(t *testing.T) {
	other := "11111111-1111-4111-8111-111111111111"
	otherVG := "nex_fedcba9876543210fedcba9876543210"
	for name, mutate := range map[string]func(l *MigrationLayout, own func(string) string){
		"disk of another VM": func(l *MigrationLayout, _ func(string) string) {
			l.Disks[0] = lvmVolumePath(lvmTestVG, lvmDiskName(other, 0))
		},
		"disk in another group": func(l *MigrationLayout, _ func(string) string) {
			l.Disks[0] = lvmVolumePath(otherVG, l.Disks[0][len("/dev/"+lvmTestVG+"/"):])
		},
		"disk outside /dev": func(l *MigrationLayout, _ func(string) string) { l.Disks[0] = "/var/lib/libvirt/images/x.qcow2" },
		"chain through a foreign": func(l *MigrationLayout, own func(string) string) {
			l.DiskChains = [][]string{{l.Disks[0], lvmVolumePath(lvmTestVG, lvmDiskName(other, 1))}}
		},
		"retained host path": func(l *MigrationLayout, _ func(string) string) {
			l.Retained = []MigrationRetained{{Path: "/etc/shadow", StorageID: "repo-1"}}
		},
		"nvram host path": func(l *MigrationLayout, _ func(string) string) { l.NVRAM = "/var/lib/libvirt/qemu/nvram/x_VARS.fd" },
		"tpm of another VM": func(l *MigrationLayout, _ func(string) string) {
			l.TPM = lvmVolumePath(lvmTestVG, lvmVolumeName(other, "tpm"))
		},
		"path traversal": func(l *MigrationLayout, own func(string) string) { l.Disks[0] = own("../" + otherVG + "/x") },
	} {
		m := manifestTestManifest(time.Date(2026, 10, 22, 8, 0, 0, 0, time.UTC))
		vm := &m.VMs[0]
		mutate(&vm.Layout, func(s string) string { return "/dev/" + lvmTestVG + "/" + s })
		if err := m.Valid(); err == nil {
			t.Errorf("%s: manifest accepted", name)
		}
	}
	good := manifestTestManifest(time.Date(2026, 10, 22, 8, 0, 0, 0, time.UTC))
	vm := &good.VMs[0]
	vm.Layout.DiskChains = [][]string{{vm.Layout.Disks[0]}}
	vm.Layout.NVRAM = lvmVolumePath(lvmTestVG, lvmNVRAMName(vm.Spec.ID))
	vm.Layout.TPM = lvmVolumePath(lvmTestVG, lvmVolumeName(vm.Spec.ID, "tpm"))
	vm.Layout.Retained = []MigrationRetained{{Path: lvmVolumePath(lvmTestVG, lvmVolumeName(vm.Spec.ID, "disk0-old")), StorageID: "repo-1"}}
	if err := good.Valid(); err != nil {
		t.Fatalf("a layout of the VM's own volumes was refused: %v", err)
	}
}

// writeManifestSlot stores raw in slot 1 with the given framing version.
func writeManifestSlot(t *testing.T, device string, format uint32, sequence uint64, raw []byte) {
	t.Helper()
	var payload bytes.Buffer
	z := gzip.NewWriter(&payload)
	if _, err := z.Write(raw); err != nil || z.Close() != nil {
		t.Fatal(err)
	}
	header := make([]byte, sharedLVMManifestHeader)
	copy(header, sharedLVMManifestMagic)
	binary.BigEndian.PutUint32(header[8:], format)
	binary.BigEndian.PutUint64(header[12:], sequence)
	binary.BigEndian.PutUint64(header[20:], uint64(payload.Len()))
	sum := sha256.Sum256(payload.Bytes())
	copy(header[28:], sum[:])
	f, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.WriteAt(payload.Bytes(), sharedLVMManifestSlot+sharedLVMManifestHeader); err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteAt(header, sharedLVMManifestSlot); err != nil {
		t.Fatal(err)
	}
}

// A format 2 manifest from an earlier release is refused, not read and not taken as absent.
func TestSharedLVMManifestRefusesEarlierFormat(t *testing.T) {
	_, _, device := manifestTestLVM(t)
	ctx := context.Background()
	m := manifestTestManifest(time.Date(2026, 10, 22, 8, 0, 0, 0, time.UTC))
	if err := WriteSharedLVMManifest(ctx, lvmTestVG, m); err != nil {
		t.Fatal(err)
	}
	m.Format = 2
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	writeManifestSlot(t, device, 1, 2, raw)
	got, err := ReadSharedLVMManifest(ctx, lvmTestVG)
	if got != nil || !errors.Is(err, ErrSharedLVMManifestInvalid) || errors.Is(err, ErrFileRecoveryIncompatible) || !strings.Contains(err.Error(), "Initialize (erase)") {
		t.Fatalf("format 2 manifest = %v, %v", got, err)
	}
	if err := WriteSharedLVMManifest(ctx, lvmTestVG, manifestTestManifest(time.Now())); !errors.Is(err, ErrSharedLVMManifestInvalid) {
		t.Fatalf("a write replaced a format 2 manifest: %v", err)
	}
}

func TestSharedLVMManifestUnsupportedNewestPayloadFailsClosed(t *testing.T) {
	_, _, device := manifestTestLVM(t)
	ctx := context.Background()
	m := manifestTestManifest(time.Date(2026, 10, 22, 8, 0, 0, 0, time.UTC))
	if err := WriteSharedLVMManifest(ctx, lvmTestVG, m); err != nil {
		t.Fatal(err)
	}
	m.Format = SharedLVMManifestFormatCompact + 1
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	writeManifestSlot(t, device, 1, 2, raw)
	got, err := ReadSharedLVMManifest(ctx, lvmTestVG)
	if got != nil || !errors.Is(err, ErrSharedLVMManifestInvalid) {
		t.Fatalf("unsupported newest payload fell back to the previous slot: %v, %v", got, err)
	}
	// A newer Core wrote it: the caller is told so, not that the LUN is damaged.
	if !errors.Is(err, ErrFileRecoveryIncompatible) {
		t.Fatalf("a newer format was not marked as written by a newer Core: %v", err)
	}
}

// An entry lists every repository the VM lies on, the manifest's own among them, and
// may carry the snapshot operation its owner had reserved.
func TestSharedLVMManifestValidChecksTheVMsRepositoriesAndPendingOperation(t *testing.T) {
	otherVG := "nex_fedcba9876543210fedcba9876543210"
	second := SharedLVMManifestRepository{ID: "repo-2", Name: "SAN 2", Generation: 1, VolumeGroup: otherVG, VolumeGroupUUID: "uuid-2"}
	// The VM's disk lies on repo-2; a retained file stays on the manifest's own repo-1.
	spanning := func() SharedLVMManifest {
		m := manifestTestManifest(time.Date(2026, 10, 22, 8, 0, 0, 0, time.UTC))
		vm := &m.VMs[0]
		vm.Spec.Disks[0].StorageID = second.ID
		vm.Layout.Spec = vm.Spec
		vm.Layout.Disks = []string{lvmVolumePath(otherVG, lvmDiskName(vm.Spec.ID, 0))}
		vm.Layout.Retained = []MigrationRetained{{Path: lvmVolumePath(lvmTestVG, lvmVolumeName(vm.Spec.ID, "disk0-old")), StorageID: "repo-1"}}
		vm.Repositories = append(vm.Repositories, second)
		sha := strings.Repeat("a", 64)
		vm.PendingOperation = &SharedLVMManifestPending{Reservation: protocol.ClusterVMRecoveryReservation{
			OperationID: "delete-1", Kind: "snapshot-delete", OwnerOperationOrder: 1, ClusterID: "cluster-1", VMID: vm.Spec.ID, OwnerHostID: "host-1", Epoch: 1,
			SpecSHA256: sha, DiskIdentitySHA256: sha, IntentSHA256: sha, TargetSnapshotID: "point-1", TargetSnapshotSHA256: sha,
		}, Intent: []byte(`{"stage":"intent"}`), Settlement: protocol.SnapshotSettlePivoted}
		return m
	}
	if err := spanning().Valid(); err != nil {
		t.Fatalf("a VM spanning two listed repositories was refused: %v", err)
	}
	for name, mutate := range map[string]func(vm *SharedLVMManifestVM){
		"own repository unlisted": func(vm *SharedLVMManifestVM) { vm.Repositories = vm.Repositories[1:] },
		"disk repository unlisted": func(vm *SharedLVMManifestVM) {
			vm.Repositories = vm.Repositories[:1]
			vm.Layout.Disks = []string{lvmVolumePath(lvmTestVG, lvmDiskName(vm.Spec.ID, 0))}
		},
		"disk outside the listed groups": func(vm *SharedLVMManifestVM) {
			vm.Layout.Disks = []string{lvmVolumePath("nex_00000000000000000000000000000000", lvmDiskName(vm.Spec.ID, 0))}
		},
		"repeated volume group":  func(vm *SharedLVMManifestVM) { vm.Repositories[1].VolumeGroup = lvmTestVG },
		"invalid host name":      func(vm *SharedLVMManifestVM) { vm.LastHostHostname = " node1" },
		"pending without intent": func(vm *SharedLVMManifestVM) { vm.PendingOperation.Intent = nil },
		"pending of another VM": func(vm *SharedLVMManifestVM) {
			vm.PendingOperation.Reservation.VMID = "11111111-1111-4111-8111-111111111111"
		},
		"no folder": func(vm *SharedLVMManifestVM) {
			vm.Spec.Folder, vm.Layout.Spec.Folder = "", ""
		},
		"layout with another folder": func(vm *SharedLVMManifestVM) {
			vm.Layout.Spec.Folder = "renamed-" + vm.Spec.ID
		},
		"layout without the folder": func(vm *SharedLVMManifestVM) { vm.Layout.Spec.Folder = "" },
	} {
		m := spanning()
		mutate(&m.VMs[0])
		if m.Valid() == nil {
			t.Errorf("%s: manifest accepted", name)
		}
	}
}

func TestSharedLVMManifestCompactReadiness(t *testing.T) {
	_, volumes, device := manifestTestLVM(t)
	ctx := context.Background()
	full := manifestTestManifest(time.Now())
	ready := func() error { return RequireSharedLVMCompactionReady(ctx, full.Repository) }
	if got := SharedLVMCompactionRefusal(ready()); got != "compact recovery manifest absent" {
		t.Fatalf("missing manifest refusal = %q", got)
	}
	// A VG whose first volume was placed before its first manifest is still recorded in format 4.
	volumes[lvmDiskName(full.VMs[0].Spec.ID, 0)] = false
	if err := WriteSharedLVMManifest(ctx, lvmTestVG, full); err != nil {
		t.Fatal(err)
	}
	if err := ready(); err != nil {
		t.Fatal(err)
	}
	wrong := full.Repository
	wrong.Generation++
	if got := SharedLVMCompactionRefusal(RequireSharedLVMCompactionReady(ctx, wrong)); got != "compact recovery manifest identity mismatch" {
		t.Fatalf("wrong generation refusal = %q", got)
	}
	if err := WriteSharedLVMManifest(ctx, lvmTestVG, full); err != nil {
		t.Fatal(err)
	}
	// Losing the latest slot leaves the previous format 4 copy.
	if err := os.Truncate(device, sharedLVMManifestSlot); err != nil {
		t.Fatal(err)
	}
	if err := ready(); err != nil {
		t.Fatal(err)
	}
}

func TestSharedLVMCompactionRefusalOmitsNativeOutput(t *testing.T) {
	err := errors.New("native command diagnostic with a device path")
	if got := SharedLVMCompactionRefusal(err); got != "manifest read failed" {
		t.Fatalf("manifest read refusal = %q", got)
	}
	if got := SharedLVMCompactionRefusal(errors.Join(err, errSharedLVMManifestActivation)); got != "shared manifest activation failed" {
		t.Fatalf("manifest activation refusal = %q", got)
	}
	if got := SharedLVMCompactionRefusal(errors.Join(err, ErrStorageRollbackUncertain)); got != "manifest deactivation failed" {
		t.Fatalf("manifest cleanup refusal = %q", got)
	}
}

func TestSharedLVMManifestWritesPendingRevertWithDevices(t *testing.T) {
	calls, volumes, _ := manifestTestLVM(t)
	m, journal := manifestImportFixture("snapshot-revert")
	v := &m.VMs[0]
	current := v.Spec
	current.Devices = []protocol.VMDevice{deviceGraphics}
	result, err := protocol.ClusterVMSnapshotRevertSpec(current, current)
	if err != nil {
		t.Fatal(err)
	}
	journal.Command.VM = &current
	journal.SnapshotRevert.ResultSpec, journal.SnapshotRevert.CapturedSpec = result, current
	intent, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(value any) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:])
	}
	intentSum := sha256.Sum256(intent)
	v.PendingOperation = &SharedLVMManifestPending{ResultSpec: &result, Intent: intent, Reservation: protocol.ClusterVMRecoveryReservation{
		OperationID: journal.Command.OperationID, Kind: "snapshot-revert", OwnerOperationOrder: 2,
		ClusterID: current.ClusterID, VMID: current.ID, OwnerHostID: current.HostID, Epoch: 1, SpecRevision: current.Revision,
		SpecSHA256: digest(current), DiskIdentitySHA256: digest(current.Disks), IntentSHA256: hex.EncodeToString(intentSum[:]),
		TargetSnapshotID: "point-1", TargetSnapshotSHA256: strings.Repeat("a", 64), ResultSpecSHA256: digest(result),
	}}
	v.Spec, v.Layout.Spec = current, current
	if err := ValidateSharedLVMManifestImport(*v); err != nil {
		t.Fatal(err)
	}
	v.Spec.Devices, v.Layout.Spec.Devices = nil, nil
	// A pending result is historical operation metadata even when the active import has
	// already dropped the original host's assignments.
	if err := ValidateSharedLVMManifestImport(*v); err != nil {
		t.Fatal(err)
	}
	if err := WriteSharedLVMManifest(context.Background(), lvmTestVG, m); err != nil {
		t.Fatalf("pending revert cannot record its required manifest before effects: %v", err)
	}
	got, err := ReadSharedLVMManifest(context.Background(), lvmTestVG)
	if err != nil {
		t.Fatal(err)
	}
	sameManifest(t, got, m)
	lastManifestCall(t, *calls, volumes)
	networks := []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}
	raw, err := testDomainXML(got.VMs[0].Spec, networks, got.VMs[0].Layout.Disks, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "<hostdev") || len(parseDomain(t, raw).Devices.Hostdev) != 0 {
		t.Fatal("the imported active definition assigned devices from its pending revert metadata")
	}
	journal.SnapshotRevert.Firmware[0].TemporaryPath = "/host/unrelated-state"
	v.PendingOperation.Intent, err = json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	intentSum = sha256.Sum256(v.PendingOperation.Intent)
	v.PendingOperation.Reservation.IntentSHA256 = hex.EncodeToString(intentSum[:])
	if err := ValidateSharedLVMManifestImport(*v); err == nil || !strings.Contains(err.Error(), "outside its own volumes") {
		t.Fatalf("device-bearing revert bypassed firmware path confinement: %v", err)
	}
}

const manifestVolumesVM = "11111111-1111-4111-8111-00000000000a"

func manifestVolumesEntry() SharedLVMManifestVM {
	disk := lvmVolumePath(lvmTestVG, lvmDiskName(manifestVolumesVM, 0))
	overlay := lvmVolumePath(lvmTestVG, lvmVolumeName(manifestVolumesVM, "snap-"+lvmOperationTag("point-a")+"-vda"))
	journal := []byte(`{"snapshot":{"firmware":[{"kind":"nvram","snapshot_path":"` + snapshotNVRAMVolume(lvmTestVG, manifestVolumesVM, "point-a", "") + `"}]}}`)
	return SharedLVMManifestVM{
		Layout:               MigrationLayout{Disks: []string{overlay}, DiskChains: [][]string{{overlay, disk}}, NVRAM: lvmVolumePath(lvmTestVG, lvmNVRAMName(manifestVolumesVM))},
		Spec:                 protocol.VMCreateSpec{ID: manifestVolumesVM},
		Repositories:         []SharedLVMManifestRepository{{VolumeGroup: lvmTestVG}},
		SnapshotHistoryItems: []protocol.ClusterVMSnapshotHistoryBlob{{Data: journal}},
	}
}

// The volumes an entry accounts for are those its layout, history and pending operation name,
// and every volume of that operation; any other volume of the VM is unrecorded, and other VMs'
// volumes are not its own.
func TestSharedLVMManifestVMUnrecordedVolumes(t *testing.T) {
	vm := manifestVolumesEntry()
	named := []string{
		lvmVolumePath(lvmTestVG, lvmDiskName(manifestVolumesVM, 0)),
		lvmVolumePath(lvmTestVG, lvmVolumeName(manifestVolumesVM, "snap-"+lvmOperationTag("point-a")+"-vda")),
		lvmVolumePath(lvmTestVG, lvmNVRAMName(manifestVolumesVM)),
		snapshotNVRAMVolume(lvmTestVG, manifestVolumesVM, "point-a", ""),
	}
	pending := snapshotNVRAMVolume(lvmTestVG, manifestVolumesVM, "snap-2", "prev-")
	extra := lvmVolumePath(lvmTestVG, lvmDiskName(manifestVolumesVM, 1))
	other := lvmVolumePath(lvmTestVG, lvmDiskName("22222222-2222-4222-8222-222222222222", 0))
	listed := append(slices.Clone(named), pending, extra, other)
	if got := vm.Unrecorded(listed); !slices.Equal(got, []string{extra, pending}) {
		t.Fatalf("unrecorded volumes = %v", got)
	}
	vm.PendingOperation = &SharedLVMManifestPending{Reservation: protocol.ClusterVMRecoveryReservation{OperationID: "snap-2"}, Intent: []byte("{}")}
	if got := vm.Unrecorded(listed); !slices.Equal(got, []string{extra}) {
		t.Fatalf("unrecorded volumes beside a pending operation = %v", got)
	}
	marked := vm
	marked.Pending, marked.ImportError, marked.UnrecordedVolumes = true, "failed", []string{extra}
	if !SameSharedLVMManifestVM(vm, marked) || SameSharedLVMManifestVM(manifestVolumesEntry(), vm) {
		t.Fatal("entries compare by their recorded VM alone")
	}
	newer := vm
	newer.Sequence++
	if SameSharedLVMManifestVM(vm, newer) {
		t.Fatal("entries of another sequence compare alike")
	}
}

func TestListSharedLVMVolumesListsEveryVMVolume(t *testing.T) {
	disk, other := lvmDiskName(manifestVolumesVM, 0), lvmDiskName("22222222-2222-4222-8222-222222222222", 0)
	fakeLVM(t, map[string]bool{disk: false, other: true, SharedLVMManifestVolume: false})
	got, err := ListSharedLVMVolumes(context.Background(), lvmTestVG)
	if err != nil || !slices.Equal(got, []string{lvmVolumePath(lvmTestVG, disk), lvmVolumePath(lvmTestVG, other)}) {
		t.Fatalf("volumes = %v, %v", got, err)
	}
	if _, err := ListSharedLVMVolumes(context.Background(), "../vg"); err == nil {
		t.Fatal("an invalid volume group was listed")
	}
}

func TestSharedLVMListingConsumersPreserveOwnershipAndActivation(t *testing.T) {
	ctx := context.Background()
	inactive, active := lvmDiskName(manifestVolumesVM, 0), lvmDiskName(manifestVolumesVM, 1)
	other := lvmDiskName("22222222-2222-4222-8222-222222222222", 0)
	invalid := lvmVolumeName(manifestVolumesVM, "../foreign")
	volumes := map[string]bool{
		inactive: false, active: true, other: true, invalid: true,
		SharedLVMManifestVolume: false, "unrelated": true,
	}
	calls := fakeLVM(t, volumes)
	got, err := ListSharedLVMVolumes(ctx, lvmTestVG)
	want := []string{lvmVolumePath(lvmTestVG, inactive), lvmVolumePath(lvmTestVG, active), lvmVolumePath(lvmTestVG, other)}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("import volumes = %v, %v", got, err)
	}
	listed, err := lvmVMVolumes(ctx, lvmTestVG, manifestVolumesVM)
	if err != nil || len(listed) != 2 || !slices.Contains(listed, lvmVolume{Name: inactive}) || !slices.Contains(listed, lvmVolume{Name: active, Active: true}) {
		t.Fatalf("VM volumes = %v, %v", listed, err)
	}
	if exists, err := sharedLVMManifestExists(ctx, lvmTestVG); err != nil || !exists {
		t.Fatalf("inactive manifest exists = %v, %v", exists, err)
	}
	if exists, err := lvmVolumeExists(ctx, lvmVolumePath(lvmTestVG, inactive)); err != nil || !exists {
		t.Fatalf("inactive disk exists = %v, %v", exists, err)
	}
	if free, err := lvmFreeDiskPath(ctx, lvmTestVG, manifestVolumesVM, nil); err != nil || free != lvmVolumePath(lvmTestVG, lvmDiskName(manifestVolumesVM, 2)) {
		t.Fatalf("free disk path = %q, %v", free, err)
	}
	if err := lvmDeactivateVM(ctx, lvmTestVG, manifestVolumesVM); err != nil {
		t.Fatal(err)
	}
	if got := (*calls)[len(*calls)-1]; got != "lvchange --activate n "+lvmTestVG+"/"+active {
		t.Fatalf("deactivation = %q", got)
	}
	if volumes[active] || !volumes[other] || !volumes[invalid] || !volumes["unrelated"] {
		t.Fatalf("deactivation changed volumes outside the VM: %v", volumes)
	}
}

func TestSharedLVMListingConsumersPropagateFailureAndValidateGroup(t *testing.T) {
	unavailable := errors.New("LVM unavailable")
	calls := 0
	setForTest(t, &nativeRun, func(context.Context, string, ...string) ([]byte, error) {
		calls++
		return nil, unavailable
	})
	for name, list := range map[string]func(string) error{
		"import": func(vg string) error {
			_, err := ListSharedLVMVolumes(context.Background(), vg)
			return err
		},
		"manifest": func(vg string) error {
			_, err := sharedLVMManifestExists(context.Background(), vg)
			return err
		},
		"VM": func(vg string) error {
			_, err := lvmVMVolumes(context.Background(), vg, manifestVolumesVM)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := list(lvmTestVG); !errors.Is(err, unavailable) {
				t.Fatalf("listing failure = %v", err)
			}
			before := calls
			if err := list("../vg"); err == nil || calls != before {
				t.Fatalf("invalid volume group reached LVM: %v, calls %d -> %d", err, before, calls)
			}
		})
	}
}
