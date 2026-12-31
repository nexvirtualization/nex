// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestVMZeroDiskDetachOnlyDiskAndAttachFirstDisk(t *testing.T) {
	const detachedID = "0123456789abcdef"

	t.Run("detach only disk auto-sets MediaBootOrder=1 and yields non-nil empty Disks", func(t *testing.T) {
		const vmID = "11111111-1111-4111-8111-111111111111"
		s := peerStore(t, "host-1", "cluster-1")
		repoDir := t.TempDir()
		localRepo := protocol.StorageRegistration{ID: "repo-local", ClusterID: "cluster-1", HostID: "host-1", Name: "Local", Path: repoDir, Kind: protocol.StorageKindLocal}
		vm := protocol.VMCreateSpec{
			ID: vmID, ClusterID: "cluster-1", HostID: "host-1", Name: "single-disk", GuestOS: "linux",
			CPU:    protocol.VMCPU{Count: 2, Model: "host-model"},
			Memory: protocol.VMMemory{Mode: "maximum", SizeMiB: 1024},
			Disks: []protocol.VMDisk{
				{StorageID: localRepo.ID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
			},
			Boot: protocol.VMBoot{Firmware: "bios", Machine: "q35", MediaBootOrder: 0},
		}
		seedAgentStorageAndVM(t, s, localRepo, vm, []string{filepath.Join(repoDir, "nex/vms", vmID, "disk-0.qcow2")})

		rev0 := 0
		translated, err := ClusterVMDiskCommand(context.Background(), s, protocol.Command{
			OperationID: "op-detach-only",
			Kind:        "vm-disk-detach",
			DiskDetach: &protocol.VMDiskDetachRequest{
				VMID: vmID, ClusterID: "cluster-1", HostID: "host-1",
				DiskName: "os", DetachedID: detachedID, ExpectedRevision: &rev0,
			},
		})
		if err != nil {
			t.Fatalf("detach only disk failed: %v", err)
		}
		if translated.Kind != "vm-update" || translated.VM == nil {
			t.Fatalf("unexpected translated command: %+v", translated)
		}
		if translated.VM.Disks == nil || len(translated.VM.Disks) != 0 {
			t.Fatalf("expected non-nil empty Disks slice, got %#v", translated.VM.Disks)
		}
		if translated.VM.Boot.MediaBootOrder != 1 {
			t.Fatalf("expected MediaBootOrder=1, got %d", translated.VM.Boot.MediaBootOrder)
		}
		if translated.VM.Revision != 1 {
			t.Fatalf("expected Revision=1, got %d", translated.VM.Revision)
		}
		// The wire format requires [] for a diskless VM.
		raw, err := json.Marshal(translated.VM)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"disks":[]`) {
			t.Fatalf("expected non-null empty disks JSON, got %s", raw)
		}
	})

	t.Run("detach only disk preserves existing MediaBootOrder > 0", func(t *testing.T) {
		const vmID = "22222222-2222-4222-8222-222222222222"
		s := peerStore(t, "host-1", "cluster-1")
		repoDir := t.TempDir()
		localRepo := protocol.StorageRegistration{ID: "repo-local", ClusterID: "cluster-1", HostID: "host-1", Name: "Local", Path: repoDir, Kind: protocol.StorageKindLocal}
		vm := protocol.VMCreateSpec{
			ID: vmID, ClusterID: "cluster-1", HostID: "host-1", Name: "single-disk-media-boot", GuestOS: "linux",
			CPU:    protocol.VMCPU{Count: 2, Model: "host-model"},
			Memory: protocol.VMMemory{Mode: "maximum", SizeMiB: 1024},
			Disks: []protocol.VMDisk{
				{StorageID: localRepo.ID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
			},
			Boot: protocol.VMBoot{Firmware: "bios", Machine: "q35", MediaBootOrder: 2},
		}
		seedAgentStorageAndVM(t, s, localRepo, vm, []string{filepath.Join(repoDir, "nex/vms", vmID, "disk-0.qcow2")})

		translated, err := ClusterVMDiskCommand(context.Background(), s, protocol.Command{
			OperationID: "op-detach-only-preserve",
			Kind:        "vm-disk-detach",
			DiskDetach: &protocol.VMDiskDetachRequest{
				VMID: vmID, ClusterID: "cluster-1", HostID: "host-1",
				DiskName: "os", DetachedID: detachedID,
			},
		})
		if err != nil {
			t.Fatalf("detach only disk failed: %v", err)
		}
		if translated.VM.Disks == nil || len(translated.VM.Disks) != 0 {
			t.Fatalf("expected non-nil empty Disks slice, got %#v", translated.VM.Disks)
		}
		if translated.VM.Boot.MediaBootOrder != 2 {
			t.Fatalf("expected existing MediaBootOrder=2 to be preserved, got %d", translated.VM.Boot.MediaBootOrder)
		}
	})

	t.Run("multi-disk detach leaving no boot device is still refused", func(t *testing.T) {
		const vmID = "33333333-3333-4333-8333-333333333333"
		s := peerStore(t, "host-1", "cluster-1")
		repoDir := t.TempDir()
		localRepo := protocol.StorageRegistration{ID: "repo-local", ClusterID: "cluster-1", HostID: "host-1", Name: "Local", Path: repoDir, Kind: protocol.StorageKindLocal}
		vm := protocol.VMCreateSpec{
			ID: vmID, ClusterID: "cluster-1", HostID: "host-1", Name: "two-disk", GuestOS: "linux",
			CPU:    protocol.VMCPU{Count: 2, Model: "host-model"},
			Memory: protocol.VMMemory{Mode: "maximum", SizeMiB: 1024},
			Disks: []protocol.VMDisk{
				{StorageID: localRepo.ID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
				{StorageID: localRepo.ID, Name: "data", SizeGiB: 20, Bus: "virtio", Thin: true, BootOrder: 0},
			},
			Boot: protocol.VMBoot{Firmware: "bios", Machine: "q35", MediaBootOrder: 0},
		}
		seedAgentStorageAndVM(t, s, localRepo, vm, []string{
			filepath.Join(repoDir, "nex/vms", vmID, "disk-0.qcow2"),
			filepath.Join(repoDir, "nex/vms", vmID, "disk-1.qcow2"),
		})

		_, err := ClusterVMDiskCommand(context.Background(), s, protocol.Command{
			OperationID: "op-detach-boot-multi",
			Kind:        "vm-disk-detach",
			DiskDetach: &protocol.VMDiskDetachRequest{
				VMID: vmID, ClusterID: "cluster-1", HostID: "host-1",
				DiskName: "os", DetachedID: detachedID,
			},
		})
		if err == nil || err.Error() != "assign a boot order to another disk or the install media before detaching this disk" {
			t.Fatalf("expected exact boot-order refusal, got: %v", err)
		}
	})

	t.Run("attach first disk onto a 0-disk VM", func(t *testing.T) {
		const vmID = "44444444-4444-4444-8444-444444444444"
		s := peerStore(t, "host-1", "cluster-1")
		repoDir := t.TempDir()
		localRepo := protocol.StorageRegistration{ID: "repo-local", ClusterID: "cluster-1", HostID: "host-1", Name: "Local", Path: repoDir, Kind: protocol.StorageKindLocal}
		vm := protocol.VMCreateSpec{
			ID: vmID, ClusterID: "cluster-1", HostID: "host-1", Name: "diskless", GuestOS: "linux",
			CPU:    protocol.VMCPU{Count: 2, Model: "host-model"},
			Memory: protocol.VMMemory{Mode: "maximum", SizeMiB: 1024},
			Disks:  []protocol.VMDisk{},
			Boot:   protocol.VMBoot{Firmware: "bios", Machine: "q35", MediaBootOrder: 1},
		}
		seedAgentStorageAndVM(t, s, localRepo, vm, nil)

		prevInspect := inspectDetachedDiskForStorage
		t.Cleanup(func() { inspectDetachedDiskForStorage = prevInspect })
		inspectDetachedDiskForStorage = func(_ context.Context, st protocol.StorageRegistration, id, _ string) (vmhost.DetachedDiskInspection, error) {
			return vmhost.DetachedDiskInspection{
				Path:    vmhost.DetachedDiskFilePath(st.Path, id),
				SizeGiB: 25,
				Thin:    true,
			}, nil
		}

		rev0 := 0
		translated, err := ClusterVMDiskCommand(context.Background(), s, protocol.Command{
			OperationID: "op-attach-first",
			Kind:        "vm-disk-attach",
			DiskAttach: &protocol.VMDiskAttachRequest{
				VMID: vmID, ClusterID: "cluster-1", HostID: "host-1", StorageID: localRepo.ID,
				DetachedID: detachedID, Name: "os", Bus: "virtio", BootOrder: 2, ExpectedRevision: &rev0,
			},
		})
		if err != nil {
			t.Fatalf("attach first disk onto 0-disk VM failed: %v", err)
		}
		if translated.Kind != "vm-update" || translated.VM == nil || len(translated.VM.Disks) != 1 {
			t.Fatalf("unexpected translated attach: %+v", translated)
		}
		d := translated.VM.Disks[0]
		if d.StorageID != localRepo.ID || d.Name != "os" || d.SizeGiB != 25 || d.Bus != "virtio" || !d.Thin || d.BootOrder != 2 || translated.VM.Revision != 1 {
			t.Fatalf("unexpected attached disk or revision: disk=%+v rev=%d", d, translated.VM.Revision)
		}
	})
}

func TestVMZeroDiskConfirmUpdateOutcomes(t *testing.T) {
	writeManagedJSON := func(t *testing.T, s *Store, name string, payload any) {
		t.Helper()
		dir := filepath.Join(s.dir, vmhost.JournalDir)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("0-disk VM update succeeds on host with 0 registered storage repositories", func(t *testing.T) {
		s := peerStore(t, "host-a", "cluster-1")
		const vmID = "55555555-5555-4555-8555-555555555555"
		prev := protocol.VMCreateSpec{
			ID: vmID, ClusterID: "cluster-1", HostID: "host-a", Name: "diskless", GuestOS: "linux",
			CPU:    protocol.VMCPU{Count: 1, Model: "host-model"},
			Memory: protocol.VMMemory{Mode: "maximum", SizeMiB: 512},
			Disks:  []protocol.VMDisk{},
			Boot:   protocol.VMBoot{Firmware: "bios", Machine: "q35", MediaBootOrder: 1},
		}
		next := prev
		next.Revision = 1
		next.Autostart = true

		writeManagedJSON(t, s, "create.json", map[string]any{
			"command": protocol.Command{OperationID: "create", Kind: "vm-create", VM: &prev},
			"result":  protocol.Result{OperationID: "create", Status: "succeeded", ObservedAt: time.Now().UTC()},
			"stage":   "defined",
		})
		writeManagedJSON(t, s, "update-1.json", map[string]any{
			"command": protocol.Command{OperationID: "update-1", Kind: "vm-update", VM: &next},
			"result":  protocol.Result{OperationID: "update-1", Status: "succeeded", ObservedAt: time.Now().UTC()},
			"stage":   "defined",
		})
		cmd := protocol.Command{OperationID: "update-1", Kind: "vm-update", VM: &next}
		s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "needs_attention"}

		got := confirmClusterVMUpdateOutcomes(context.Background(), s, []protocol.ManagedOutcome{
			{OperationID: cmd.OperationID, Kind: "vm-update", ID: vmID, Status: "succeeded"},
		}, nil)
		if len(got) != 1 || got[0].Status != "succeeded" {
			t.Fatalf("0-disk VM update on 0-storage host should stay succeeded, got: %+v", got)
		}
	})

	t.Run("0-disk VM referencing media still requires storage when storage list is empty", func(t *testing.T) {
		s := peerStore(t, "host-a", "cluster-1")
		const vmID = "55555555-5555-4555-8555-555555555556"
		next := protocol.VMCreateSpec{
			ID: vmID, ClusterID: "cluster-1", HostID: "host-a", Name: "iso-only", GuestOS: "linux",
			CPU:      protocol.VMCPU{Count: 1, Model: "host-model"},
			Memory:   protocol.VMMemory{Mode: "maximum", SizeMiB: 512},
			Disks:    []protocol.VMDisk{},
			MediaID:  "media-1",
			Boot:     protocol.VMBoot{Firmware: "bios", Machine: "q35", MediaBootOrder: 1},
			Revision: 1,
		}
		cmd := protocol.Command{OperationID: "update-media", Kind: "vm-update", VM: &next}
		s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "needs_attention"}

		got := confirmClusterVMUpdateOutcomes(context.Background(), s, []protocol.ManagedOutcome{
			{OperationID: cmd.OperationID, Kind: "vm-update", ID: vmID, Status: "succeeded"},
		}, nil)
		if len(got) != 1 || got[0].Status != "needs_attention" || !strings.Contains(got[0].Error, "Could not read VM storage") {
			t.Fatalf("media-referencing 0-disk VM with empty storage should be unconfirmed, got: %+v", got)
		}
	})

	t.Run("0-disk VM update fails closed when managed storage state is unreadable", func(t *testing.T) {
		s := peerStore(t, "host-a", "cluster-1")
		const vmID = "55555555-5555-4555-8555-555555555557"
		next := protocol.VMCreateSpec{
			ID: vmID, ClusterID: "cluster-1", HostID: "host-a", Name: "diskless-corrupt", GuestOS: "linux",
			CPU:      protocol.VMCPU{Count: 1, Model: "host-model"},
			Memory:   protocol.VMMemory{Mode: "maximum", SizeMiB: 512},
			Disks:    []protocol.VMDisk{},
			Boot:     protocol.VMBoot{Firmware: "bios", Machine: "q35", MediaBootOrder: 1},
			Revision: 1,
		}
		dir := filepath.Join(s.dir, vmhost.JournalDir)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "corrupt.json"), []byte("{not-json"), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := protocol.Command{OperationID: "update-corrupt", Kind: "vm-update", VM: &next}
		s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "needs_attention"}

		got := confirmClusterVMUpdateOutcomes(context.Background(), s, []protocol.ManagedOutcome{
			{OperationID: cmd.OperationID, Kind: "vm-update", ID: vmID, Status: "succeeded"},
		}, nil)
		if len(got) != 1 || got[0].Status != "needs_attention" || !strings.Contains(got[0].Error, "Could not read VM storage") {
			t.Fatalf("corrupt managed journal with empty storage should fail closed, got: %+v", got)
		}
	})

	t.Run("formerly shared VM running 0->0 update after restart reconciles with cluster master", func(t *testing.T) {
		s := peerStore(t, "host-a", "cluster-1")
		if err := EnsureClusterMembership(s); err != nil {
			t.Fatal(err)
		}
		const vmID = "66666666-6666-4666-8666-666666666666"
		sharedRepo := protocol.StorageRegistration{
			ID: "repo-nfs", ClusterID: "cluster-1", HostID: "host-a", Name: "NFS", Kind: protocol.StorageKindNFS,
			Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "192.0.2.20", Export: "/srv/nfs"}},
		}
		rev0 := protocol.VMCreateSpec{
			ID: vmID, ClusterID: "cluster-1", HostID: "host-a", Name: "shared-to-zero", GuestOS: "linux",
			CPU:    protocol.VMCPU{Count: 1, Model: "host-model"},
			Memory: protocol.VMMemory{Mode: "maximum", SizeMiB: 512},
			Disks:  []protocol.VMDisk{{StorageID: sharedRepo.ID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1}},
			Boot:   protocol.VMBoot{Firmware: "bios", Machine: "q35"},
		}
		rev1 := rev0
		rev1.Revision = 1
		rev1.Disks = []protocol.VMDisk{}
		rev1.Boot.MediaBootOrder = 1
		rev2 := rev1
		rev2.Revision = 2
		rev2.Autostart = true

		// Revision 1 detaches the last shared disk. Revision 2 edits the diskless VM.
		writeManagedJSON(t, s, "storage-nfs.json", map[string]any{
			"command":         protocol.Command{OperationID: "storage-nfs", Kind: "storage-register", Storage: &sharedRepo},
			"applied_storage": &sharedRepo,
			"result":          protocol.Result{OperationID: "storage-nfs", Status: "succeeded", ObservedAt: time.Now().UTC()},
			"stage":           "registered",
		})
		writeManagedJSON(t, s, "vm-create.json", map[string]any{
			"command": protocol.Command{OperationID: "vm-create", Kind: "vm-create", VM: &rev0},
			"result":  protocol.Result{OperationID: "vm-create", Status: "succeeded", ObservedAt: time.Now().UTC()},
			"stage":   "defined",
		})
		writeManagedJSON(t, s, "vm-update-1.json", map[string]any{
			"command": protocol.Command{OperationID: "vm-update-1", Kind: "vm-update", VM: &rev1},
			"result":  protocol.Result{OperationID: "vm-update-1", Status: "succeeded", ObservedAt: time.Now().UTC()},
			"stage":   "defined",
		})
		writeManagedJSON(t, s, "vm-update-2.json", map[string]any{
			"command": protocol.Command{OperationID: "vm-update-2", Kind: "vm-update", VM: &rev2},
			"result":  protocol.Result{OperationID: "vm-update-2", Status: "succeeded", ObservedAt: time.Now().UTC()},
			"stage":   "defined",
		})

		// Revision 2 stays in needs_attention until the master commits it.
		if err := clusterVMLocal(s, vmID, "define", nil, true, &rev1, nil); err != nil {
			t.Fatal(err)
		}
		cmd2 := protocol.Command{OperationID: "vm-update-2", Kind: "vm-update", VM: &rev2}
		s.State.Journal[cmd2.OperationID] = JournalEntry{Command: &cmd2, Status: "needs_attention"}

		unconfirmed := confirmClusterVMUpdateOutcomes(context.Background(), s, []protocol.ManagedOutcome{
			{OperationID: cmd2.OperationID, Kind: "vm-update", ID: vmID, Status: "succeeded"},
		}, nil)
		if len(unconfirmed) != 1 || unconfirmed[0].Status != "needs_attention" {
			t.Fatalf("formerly shared 0->0 update must wait for master confirmation when master holds rev1, got: %+v", unconfirmed)
		}

		if err := clusterVMLocalUpdate(s, vmID, "update-reserve", "vm-update-2", &rev1, &rev2, nil); err != nil {
			t.Fatal(err)
		}
		evidence := vmhost.VMUpdateEvidence{OperationID: "vm-update-2", Status: "succeeded", Previous: rev1, Current: rev2}
		if err := clusterVMLocalUpdate(s, vmID, "update-commit", "vm-update-2", nil, nil, &evidence); err != nil {
			t.Fatal(err)
		}

		confirmed := confirmClusterVMUpdateOutcomes(context.Background(), s, []protocol.ManagedOutcome{
			{OperationID: cmd2.OperationID, Kind: "vm-update", ID: vmID, Status: "succeeded"},
		}, nil)
		if len(confirmed) != 1 || confirmed[0].Status != "succeeded" || s.State.Journal[cmd2.OperationID].Status != "succeeded" {
			t.Fatalf("formerly shared 0->0 update did not reconcile cleanly with master: got=%+v journal=%#v", confirmed, s.State.Journal[cmd2.OperationID])
		}
	})
}

func TestVMZeroDiskSnapshotRefusal(t *testing.T) {
	const vmID = "77777777-7777-4777-8777-777777777777"
	s := peerStore(t, "host-a", "cluster-1")
	vm := &protocol.VMCreateSpec{
		ID: vmID, ClusterID: "cluster-1", HostID: "host-a", Name: "diskless", GuestOS: "linux",
		CPU:    protocol.VMCPU{Count: 1, Model: "host-model"},
		Memory: protocol.VMMemory{Mode: "maximum", SizeMiB: 512},
		Disks:  []protocol.VMDisk{},
		Boot:   protocol.VMBoot{Firmware: "bios", Machine: "q35", MediaBootOrder: 1},
	}
	writeSnapshotTestVMJournal(t, s, vm)
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))

	createCmd := protocol.Command{
		OperationID: "snap-zero-1",
		Kind:        "snapshot-create",
		VM:          vm,
		Snapshot:    &protocol.VMSnapshotRequest{Name: "zero"},
	}
	res, err := runSnapshotOperation(context.Background(), s, engine, createCmd, 1)
	if err != nil || res.Status != "failed" || res.Error != "cannot take a snapshot of a VM with no disks" {
		t.Fatalf("expected 0-disk snapshot-create refusal, got res=%+v err=%v", res, err)
	}

	cloneCmd := protocol.Command{
		OperationID: "clone-zero-1",
		Kind:        "snapshot-clone",
		VM:          vm,
		Snapshot: &protocol.VMSnapshotRequest{
			SnapshotID: "clone-point-1",
			Clone: &protocol.SnapshotCloneRequest{
				NewVMID:     "88888888-8888-4888-8888-888888888888",
				NewVMName:   "cloned-diskless",
				StorageID:   "repo-local",
				FromCurrent: true,
			},
		},
	}
	res, err = runSnapshotOperation(context.Background(), s, engine, cloneCmd, 2)
	if err != nil || res.Status != "failed" || res.Error != "cannot clone a VM with no disks" {
		t.Fatalf("expected 0-disk snapshot-clone (FromCurrent) refusal, got res=%+v err=%v", res, err)
	}

	// Admission must reject the request before it reaches the worker.
	admit := acceptSnapshotRequest(context.Background(), s, SnapshotRequest{
		VMID: vmID,
		Command: &protocol.Command{
			OperationID: "snap-zero-admit",
			Kind:        "snapshot-create",
			Snapshot:    &protocol.VMSnapshotRequest{Name: "zero"},
		},
	})
	if !errors.Is(admit.Err, ErrSnapshotInvalid) || !strings.Contains(admit.Err.Error(), "cannot take a snapshot of a VM with no disks") {
		t.Fatalf("expected ErrSnapshotInvalid with 0-disk refusal, got: %#v", admit)
	}
}

type zeroDiskCrossSiteHost struct {
	crossSiteHost
}

func (z zeroDiskCrossSiteHost) diskSources(ctx context.Context, s *Store, spec protocol.VMCreateSpec, layout vmhost.MigrationLayout) ([]vmhost.MigrationDiskSource, error) {
	if len(spec.Disks) == 0 {
		return nil, nil
	}
	return z.crossSiteHost.diskSources(ctx, s, spec, layout)
}

func TestVMZeroDiskCrossSiteRefusalIncludingUEFITPM(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.host.uefi = true
	l.host.tpm = true

	// A diskless UEFI guest with a TPM still has NVRAM and swtpm files.
	prevNative := crossSiteNative
	crossSiteNative = zeroDiskCrossSiteHost{crossSiteHost: prevNative}
	t.Cleanup(func() { crossSiteNative = prevNative })

	record, _ := l.srcRecord()
	record.Spec.Disks = []protocol.VMDisk{}
	record.Spec.Boot.Firmware = "uefi"
	record.Spec.Boot.TPM = protocol.TPM20
	record.Spec.Boot.MediaBootOrder = 1
	l.host.specs[crossSiteLabVM] = record.Spec
	writeClusterVMRecord(t, l.src, record)

	answer := l.sourceAnswer()
	// A nonempty file list isolates the check for missing disks.
	if len(answer.Files) != 2 {
		t.Fatalf("expected nvram and swtpm files to be reported by prepare, got files=%+v blockers=%v", answer.Files, answer.Blockers)
	}
	if !slices.Contains(answer.Blockers, "The VM has no disks to copy.") {
		t.Fatalf("expected 0-disk cross-site blocker, got blockers=%v", answer.Blockers)
	}
}
