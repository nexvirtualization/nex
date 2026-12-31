// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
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

// An import holds the LUN to the size and WWID the operator confirmed, then only joins the
// volume group already on it: nothing is written, and a changed LUN is refused before its
// lockspace starts.
func TestPrepareSharedLVMImportJoinsOnlyTheConfirmedLUN(t *testing.T) {
	for _, tc := range []struct {
		name string
		size uint64
		ok   bool
	}{{"confirmed", 1 << 40, true}, {"resized", 1<<40 + 4096, false}} {
		t.Run(tc.name, func(t *testing.T) {
			setForTest(t, &sanlockRuntimeRoot, t.TempDir())
			isolateLibvirtRestart(t)
			h := newSharedLVMHost()
			h.lockspace = ""
			_, lun := initializationFixture(t)
			lun.FSType, lun.UUID = "LVM2_member", sharedLVMPhysicalVolumeUUID(testVolumeGroup)
			setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if name == "lsblk" && slices.Contains(args, "--bytes") {
					h.calls = append(h.calls, "lsblk --bytes")
					return json.Marshal(map[string]any{"blockdevices": []initializationBlock{lun}})
				}
				if name == "vgchange" {
					h.lockspace = newSharedLVMHost().lockspace
				}
				return h.run(ctx, name, args...)
			})
			ctx := context.WithValue(WithSanlockHostID(context.Background(), 2), iscsiImportKey{}, tc.size)
			a, err := prepareSharedLVM(ctx, sharedLVMTestRegistration())
			if tc.ok != (err == nil) || !h.ran("lsblk --bytes") {
				t.Fatalf("import preparation = %+v, %v; calls %q", a, err, h.calls)
			}
			for _, write := range []string{"wipefs", "pvcreate", "vgcreate"} {
				if h.ran(write) {
					t.Fatalf("an import wrote the LUN: %q", h.calls)
				}
			}
			if h.ran("vgchange --lockstart") != tc.ok {
				t.Fatalf("lockspace start after a %s LUN: %q", tc.name, h.calls)
			}
		})
	}
}

type importLab struct {
	t        *testing.T
	e        *ManagedEngine
	prepares int
	fail     error
	calls    *[]string
	device   string
	// lvchangeFail refuses manifest activations by mode: "sy" for a read, "n" for release.
	lvchangeFail map[string]error
}

const importTestWWID = "3600508b400105e210000900000490000"

// newImportLab stands a native attach of lvmTestVG in for prepareISCSI and fakes the volume
// group's LVM commands, so the recovery manifest is read through the real volume I/O. A
// rejected registration's detach finds the lockspace started and stops it.
func newImportLab(t *testing.T) *importLab {
	l := &importLab{t: t, e: NewManaged(filepath.Join(t.TempDir(), "managed")), lvchangeFail: map[string]error{}}
	if err := os.MkdirAll(l.e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	setForTest(t, &iscsiNodeRoot, t.TempDir())
	setForTest(t, &iscsiOwnerRoot, t.TempDir())
	l.calls, _, l.device = manifestTestLVM(t)
	lvm := nativeRun
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		out, err := lvm(ctx, name, args...)
		switch {
		case name == "lvchange" && l.lvchangeFail[args[1]] != nil:
			return nil, l.lvchangeFail[args[1]]
		case name == "lvmlockctl":
			return []byte(newSharedLVMHost().lockspace), nil
		}
		return out, err
	})
	access := storageAccess{Path: "/dev/" + lvmTestVG, Health: "healthy", Total: 1 << 40, Available: 1 << 39,
		Observed: protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: "iqn.2026-01.test:shared", LUN: 1, WWID: importTestWWID, VolumeGroupUUID: testVolumeGroupUUID}}}
	setForTest(t, &storagePrepareAtFn, func(ctx context.Context, s protocol.StorageRegistration, _ string) (storageAccess, error) {
		if _, initializing := ctx.Value(iscsiInitializeKey{}).(iscsiInitialization); initializing {
			t.Fatal("an import was authorized to erase the LUN")
		}
		if size, _ := ctx.Value(iscsiImportKey{}).(uint64); size != 1<<40 || s.Source.ISCSI.VolumeGroup != lvmTestVG || s.ID == "" {
			t.Fatalf("import preparation of %+v with size %d", s.Source.ISCSI, size)
		}
		l.prepares++
		return access, l.fail
	})
	setForTest(t, &managedStorageReadyFn, func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		return access, nil
	})
	return l
}

func (l *importLab) command(operationID string) protocol.Command {
	return protocol.Command{OperationID: operationID, Kind: "storage-register",
		Storage: &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "Recovered SAN", Kind: protocol.StorageKindISCSI,
			Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-01.test:shared", LUN: 1,
				WWID: importTestWWID, Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: lvmTestVG}}},
		StorageImport: &protocol.StorageImportRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "IMPORT " + importTestWWID}}
}

func (l *importLab) writeManifest(edit func(*SharedLVMManifest)) {
	m := manifestTestManifest(time.Date(2026, 10, 22, 8, 0, 0, 0, time.UTC))
	if edit != nil {
		edit(&m)
	}
	if err := WriteSharedLVMManifest(context.Background(), lvmTestVG, m); err != nil {
		l.t.Fatal(err)
	}
}

func (l *importLab) execute(c protocol.Command) protocol.Result {
	l.t.Helper()
	r, err := l.e.Execute(context.Background(), c, nil)
	if err != nil {
		l.t.Fatal(err)
	}
	return r
}

// repository is the one shared LVM repository this engine projects, read from a fresh engine
// so every journal is validated again.
func (l *importLab) repository() protocol.StorageRegistration {
	l.t.Helper()
	applied, checks := NewManaged(l.e.stateDir).AppliedStorage()
	for _, check := range checks {
		if check.Status != "healthy" {
			l.t.Fatalf("journal re-read: %+v", checks)
		}
	}
	var found []protocol.StorageRegistration
	for _, s := range applied {
		if protocol.IsSharedLVM(s) {
			found = append(found, s)
		}
	}
	if len(found) != 1 {
		l.t.Fatalf("shared LVM repositories = %+v", applied)
	}
	return found[0]
}

func TestStorageImportRestoresTheManifestRepositoryIdentity(t *testing.T) {
	l := newImportLab(t)
	l.writeManifest(nil)
	c := l.command("import-1")
	if r := l.execute(c); r.Status != "succeeded" {
		t.Fatalf("import = %+v", r)
	}
	s := l.repository()
	if s.ID != "repo-1" || s.Generation != 3 || s.Name != "Recovered SAN" || s.Source.ISCSI.VolumeGroup != lvmTestVG ||
		s.Identity.ISCSI == nil || s.Identity.ISCSI.VolumeGroupUUID != testVolumeGroupUUID {
		t.Fatalf("imported repository = %+v", s)
	}
	if r := l.execute(c); r.Status != "succeeded" || l.prepares != 1 || l.repository().ID != "repo-1" {
		t.Fatalf("replayed import = %+v after %d preparations", r, l.prepares)
	}
	// The same volume group cannot be imported twice, under either identity.
	if r := l.execute(l.command("import-2")); r.Status != "failed" || l.prepares != 1 {
		t.Fatalf("second import of a registered volume group = %+v after %d preparations", r, l.prepares)
	}
}

func TestStorageImportKeepsItsNewIdentityWithoutAMatchingFreeManifestID(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*importLab)
	}{
		{"no manifest", func(*importLab) {}},
		{"other volume group UUID", func(l *importLab) {
			l.writeManifest(func(m *SharedLVMManifest) { m.Repository.VolumeGroupUUID = "Other0-1234-5678-9abc-def0-1234-567890" })
		}},
		{"corrupt manifest", func(l *importLab) {
			l.writeManifest(nil)
			// The only copy, in slot 0, no longer matches its checksum.
			f, err := os.OpenFile(l.device, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err = f.WriteAt([]byte{0xff, 0x00, 0xff}, sharedLVMManifestHeader+10); err != nil {
				t.Fatal(err)
			}
		}},
		{"ID already used", func(l *importLab) {
			l.writeManifest(nil)
			nfs := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", Name: "Old", Kind: protocol.StorageKindNFS, Generation: 1,
				Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/vms"}}}
			if err := l.e.save(managedJournal{Command: protocol.Command{OperationID: "old-nfs", Kind: "storage-register", Storage: &nfs},
				Result: protocol.Result{OperationID: "old-nfs", Status: "succeeded"}, AppliedStorage: &nfs, Stage: "applied"}); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newImportLab(t)
			tc.setup(l)
			if r := l.execute(l.command("import-1")); r.Status != "succeeded" {
				t.Fatalf("import = %+v", r)
			}
			if s := l.repository(); s.ID == "repo-1" || s.ID == "" || s.Generation != 1 {
				t.Fatalf("imported repository = %+v", s)
			}
		})
	}
}

// An import whose attach outcome was uncertain is reconciled by replaying it; the replay reads
// the manifest again and converges on the same restored repository.
func TestStorageImportReplayAfterUncertainAttachConverges(t *testing.T) {
	l := newImportLab(t)
	l.writeManifest(nil)
	l.fail = fmt.Errorf("%w: observe lockspace start: timed out", ErrStorageRollbackUncertain)
	c := l.command("import-1")
	if r := l.execute(c); r.Status != "needs_attention" {
		t.Fatalf("uncertain import = %+v", r)
	}
	js, err := NewManaged(l.e.stateDir).journals()
	if err != nil || len(js) != 1 || js[0].AppliedStorage == nil || js[0].AppliedStorage.ID == "repo-1" || js[0].Stage == "initializing" {
		t.Fatalf("uncertain import journal = %+v, %v", js, err)
	}
	l.fail = nil
	if r := l.execute(c); r.Status != "succeeded" || l.prepares != 2 {
		t.Fatalf("replayed import = %+v after %d preparations", r, l.prepares)
	}
	if s := l.repository(); s.ID != "repo-1" || s.Generation != 3 {
		t.Fatalf("replayed repository = %+v", s)
	}
}

// A manifest Core could not read is no proof the repository has none: the import fails before
// it commits a new identity, releases the manifest volume before the lockspace, and a retry
// that reads it restores the recorded repository.
func TestStorageImportFailsWhenItsManifestCannotBeRead(t *testing.T) {
	for _, tc := range []struct {
		mode, status, retry string
	}{
		// A refused activation left nothing active: an ordinary failure, retried as a new import.
		{"sy", "failed", "import-2"},
		// A volume that may still be active is uncertain; reconciliation replays the same import.
		{"n", "needs_attention", "import-1"},
	} {
		t.Run(tc.status, func(t *testing.T) {
			l := newImportLab(t)
			l.writeManifest(nil)
			*l.calls = nil
			l.lvchangeFail[tc.mode] = errors.New("lock held by another host")
			r := l.execute(l.command("import-1"))
			if r.Status != tc.status || !strings.Contains(r.Error, "recovery manifest could not be read") {
				t.Fatalf("import with an unreadable manifest = %+v", r)
			}
			if applied, _ := NewManaged(l.e.stateDir).AppliedStorage(); slices.ContainsFunc(applied, protocol.IsSharedLVM) {
				t.Fatalf("a failed import committed a repository: %+v", applied)
			}
			released := slices.Index(*l.calls, "lvchange --activate n "+lvmTestVG+"/"+SharedLVMManifestVolume)
			stopped := slices.Index(*l.calls, "vgchange --lockstop "+lvmTestVG)
			if released < 0 || stopped < released {
				t.Fatalf("the rejected import did not release the manifest before its lockspace: %q", *l.calls)
			}
			delete(l.lvchangeFail, tc.mode)
			if r = l.execute(l.command(tc.retry)); r.Status != "succeeded" {
				t.Fatalf("retried import = %+v", r)
			}
			if s := l.repository(); s.ID != "repo-1" || s.Generation != 3 {
				t.Fatalf("retried repository = %+v", s)
			}
		})
	}
}
