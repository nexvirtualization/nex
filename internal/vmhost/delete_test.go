// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestManagedDeleteRetainsOrWipesDisks(t *testing.T) {
	vm := managedTestVM()
	vm.MediaID = ""
	storageRoot := t.TempDir()
	disk := filepath.Join(storageRoot, "nex/vms", vm.Folder, "disk-0.qcow2")
	if err := os.MkdirAll(filepath.Dir(disk), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(disk, []byte("guest-data"), 0600); err != nil {
		t.Fatal(err)
	}
	seed := func(t *testing.T, e *ManagedEngine) {
		t.Helper()
		if err := os.MkdirAll(e.stateDir, 0700); err != nil {
			t.Fatal(err)
		}
		create := protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &vm}
		storage := protocol.StorageRegistration{ID: "s", ClusterID: vm.ClusterID, HostID: vm.HostID, Path: storageRoot, Kind: protocol.StorageKindLocal}
		if err := e.save(managedJournal{Command: protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &storage}, Result: protocol.Result{OperationID: "storage-1", Status: "succeeded"}}); err != nil {
			t.Fatal(err)
		}
		if err := e.save(managedJournal{
			Command: create,
			Result:  protocol.Result{OperationID: create.OperationID, Status: "succeeded"},
			Stage:   "defined",
			Disks:   []string{disk},
			Targets: []string{"vda"}, MediaTarget: "sda",
		}); err != nil {
			t.Fatal(err)
		}
	}
	command := func(op string, wipe bool) protocol.Command {
		return protocol.Command{OperationID: op, Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, DeleteDisks: wipe}}
	}

	t.Run("retain", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		log := filepath.Join(t.TempDir(), "virsh.log")
		fakeCommand(t, "virsh", `echo "$3 $4 $5" >> "$VMHOST_LOG"; case "$3" in
domstate) echo 'shut off';;
list) ;;
snapshot-list) ;;
checkpoint-list) printf '\n';;
undefine) [ "$5" = "--nvram" ] || exit 3; exit 0;;
*) exit 2;; esac`)
		t.Setenv("VMHOST_LOG", log)
		e := managedTestEngine(dir)
		seed(t, e)
		deleteCommand := command("del-retain", false)
		r, err := e.Execute(context.Background(), deleteCommand, nil)
		if err != nil || r.Status != "succeeded" {
			t.Fatalf("retain delete: %+v %v", r, err)
		}
		if _, err := os.Stat(disk); err != nil {
			t.Fatalf("disk must remain: %v", err)
		}
		applied, _ := e.Applied(context.Background())
		if len(applied.VMs) != 0 || len(applied.DeletedVMs) != 1 || !applied.DeletedVMs[0].Tombstone || applied.DeletedVMs[0].ID != vm.ID {
			t.Fatalf("applied after retain: %+v", applied)
		}
		js, _ := e.journals()
		found := false
		for _, j := range js {
			if j.Command.Kind == "vm-delete" && len(j.Retained) == 1 && j.Retained[0] == disk {
				found = true
			}
		}
		if !found {
			t.Fatal("retained disk path missing from delete journal")
		}
		calls, _ := os.ReadFile(log)
		if !strings.Contains(string(calls), "undefine "+vm.ID+" --nvram") {
			t.Fatalf("undefine calls: %q", calls)
		}
	})

	t.Run("wipe", func(t *testing.T) {
		stubStorageReady(t, storageAccess{Path: storageRoot, Total: 1 << 40, Available: 1 << 40})
		wipeDisk := filepath.Join(storageRoot, "nex/vms", vm.Folder, "wipe-disk.qcow2")
		if err := os.MkdirAll(filepath.Dir(wipeDisk), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wipeDisk, []byte("guest-data"), 0600); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "state")
		fakeCommand(t, "virsh", `case "$3" in
domstate) echo 'shut off';;
list) ;;
snapshot-list) ;;
checkpoint-list) printf '\n';;
undefine) exit 0;;
*) exit 2;; esac`)
		e := managedTestEngine(dir)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		create := protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &vm}
		storage := protocol.StorageRegistration{ID: "s", ClusterID: vm.ClusterID, HostID: vm.HostID, Path: storageRoot, Kind: protocol.StorageKindLocal}
		if err := e.save(managedJournal{Command: protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &storage}, Result: protocol.Result{OperationID: "storage-1", Status: "succeeded"}}); err != nil {
			t.Fatal(err)
		}
		if err := e.save(managedJournal{
			Command: create,
			Result:  protocol.Result{OperationID: create.OperationID, Status: "succeeded"},
			Stage:   "defined",
			Disks:   []string{wipeDisk},
			Targets: []string{"vda"}, MediaTarget: "sda",
		}); err != nil {
			t.Fatal(err)
		}
		deleteCommand := command("del-wipe", true)
		r, err := e.Execute(context.Background(), deleteCommand, nil)
		if err != nil || r.Status != "succeeded" {
			t.Fatalf("wipe delete: %+v %v", r, err)
		}
		if _, err := os.Stat(wipeDisk); !os.IsNotExist(err) {
			t.Fatalf("disk must be removed: %v", err)
		}
		applied, _ := e.Applied(context.Background())
		if len(applied.VMs) != 0 || len(applied.DeletedVMs) != 1 {
			t.Fatalf("applied after wipe: %+v", applied)
		}
	})

	t.Run("refuse-running", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		fakeCommand(t, "virsh", `case "$3" in domstate) echo running;; *) exit 2;; esac`)
		e := managedTestEngine(dir)
		seed(t, e)
		deleteCommand := command("del-run", false)
		r, err := e.Execute(context.Background(), deleteCommand, nil)
		if err != nil || r.Status != "failed" || !strings.Contains(r.Error, "stop the VM") {
			t.Fatalf("running delete must refuse: %+v %v", r, err)
		}
		if _, err := os.Stat(disk); err != nil {
			t.Fatal("refused delete must not touch disks")
		}
	})
}

func TestValidateManagedDelete(t *testing.T) {
	vm := managedTestVM()
	ok := protocol.Command{OperationID: "d1", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID}}
	if err := validateManaged(ok); err != nil {
		t.Fatal(err)
	}
	bad := ok
	bad.Delete = &protocol.VMDeleteRequest{VMID: "not-a-uuid", ClusterID: vm.ClusterID, HostID: vm.HostID}
	if validateManaged(bad) == nil {
		t.Fatal("invalid VM id accepted")
	}
	both := ok
	both.Power = &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "start"}
	if validateManaged(both) == nil {
		t.Fatal("two payloads accepted")
	}
}

// Per-VM host state outlives the revision that created it. A VM created with a TPM, then edited
// to drop it, still has swtpm state under /var/lib/libvirt/swtpm/<uuid> holding its endorsement
// key and whatever the guest sealed to it; the same applies to the NVRAM file of a VM that was
// created UEFI and edited to BIOS. Asking only the current definition left both behind, so the
// undefine flags come from every revision the journal holds.
func TestManagedDeleteRemovesStateAnEditDroppedLater(t *testing.T) {
	for _, c := range []struct {
		name        string
		first, next func(*protocol.VMCreateSpec)
		want        []string
		absent      []string
	}{
		{
			name:  "TPM removed by a later edit",
			first: func(v *protocol.VMCreateSpec) { v.Boot.TPM = protocol.TPM20 },
			next:  func(v *protocol.VMCreateSpec) { v.Boot.TPM = protocol.TPMNone },
			want:  []string{"--tpm", "--nvram"},
		},
		{
			name:   "UEFI changed to BIOS by a later edit",
			first:  func(v *protocol.VMCreateSpec) { v.Boot.Firmware = "uefi" },
			next:   func(v *protocol.VMCreateSpec) { v.Boot.Firmware = "bios"; v.Boot.SecureBoot = "" },
			want:   []string{"--nvram"},
			absent: []string{"--tpm"},
		},
		{
			name:   "never had either",
			first:  func(v *protocol.VMCreateSpec) { v.Boot.Firmware = "bios" },
			next:   func(v *protocol.VMCreateSpec) { v.Description = "edited" },
			absent: []string{"--tpm", "--nvram"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			created := managedTestVM()
			created.MediaID = ""
			c.first(&created)
			edited := created
			edited.Revision = 1
			c.next(&edited)

			dir := filepath.Join(t.TempDir(), "state")
			log := filepath.Join(t.TempDir(), "virsh.log")
			fakeCommand(t, "virsh", `echo "$*" >> "$VMHOST_LOG"; case "$3" in
domstate) echo 'shut off';;
list) ;;
snapshot-list) ;;
checkpoint-list) printf '\n';;
undefine) exit 0;;
*) exit 2;; esac`)
			t.Setenv("VMHOST_LOG", log)
			e := managedTestEngine(dir)
			stubManagedDiskChains(e)
			if err := os.MkdirAll(e.stateDir, 0700); err != nil {
				t.Fatal(err)
			}
			disk := filepath.Join(t.TempDir(), "disk-0.qcow2")
			if err := os.WriteFile(disk, []byte("guest-data"), 0600); err != nil {
				t.Fatal(err)
			}
			for i, v := range []protocol.VMCreateSpec{created, edited} {
				kind, op := "vm-create", "create-1"
				if i == 1 {
					kind, op = "vm-update", "update-1"
				}
				spec := v
				cmd := protocol.Command{OperationID: op, Kind: kind, VM: &spec}
				if err := e.save(managedJournal{
					Command: cmd,
					Result:  protocol.Result{OperationID: op, Status: "succeeded"},
					Stage:   "defined",
					Disks:   []string{disk}, Targets: []string{"vda"}, MediaTarget: "sda",
				}); err != nil {
					t.Fatal(err)
				}
			}
			del := protocol.Command{OperationID: "del-1", Kind: "vm-delete",
				Delete: &protocol.VMDeleteRequest{VMID: created.ID, ClusterID: created.ClusterID, HostID: created.HostID}}
			r, err := e.Execute(context.Background(), del, nil)
			if err != nil || r.Status != "succeeded" {
				t.Fatalf("delete: %+v %v", r, err)
			}
			calls, _ := os.ReadFile(log)
			var undefine string
			for _, line := range strings.Split(string(calls), "\n") {
				if strings.Contains(line, "undefine") {
					undefine = line
				}
			}
			if undefine == "" {
				t.Fatalf("no undefine call: %q", calls)
			}
			for _, flag := range c.want {
				if !strings.Contains(undefine, flag) {
					t.Errorf("undefine %q must carry %s: state the edit dropped would survive deletion", undefine, flag)
				}
			}
			for _, flag := range c.absent {
				if strings.Contains(undefine, flag) {
					t.Errorf("undefine %q must not carry %s: the VM never had it", undefine, flag)
				}
			}
		})
	}
}

// deleteResumeHost is a fake libvirt whose domain stays listed until undefine runs.
func deleteResumeHost(t *testing.T, defined bool) (log string) {
	t.Helper()
	vm := managedTestVM()
	log = filepath.Join(t.TempDir(), "virsh.log")
	gone := filepath.Join(t.TempDir(), "gone")
	if !defined {
		if err := os.WriteFile(gone, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("VMHOST_LOG", log)
	t.Setenv("VMHOST_GONE", gone)
	fakeCommand(t, "virsh", `case "$3" in
domstate) [ -f "$VMHOST_GONE" ] && exit 1; echo 'shut off';;
list) [ -n "$VMHOST_SNAP" ] && cp "$VMHOST_STATE/del-1.json" "$VMHOST_SNAP"; [ -f "$VMHOST_GONE" ] || echo `+vm.ID+`;;
checkpoint-list) printf '\n';;
undefine) echo "$*" >> "$VMHOST_LOG"; touch "$VMHOST_GONE";;
*) exit 2;; esac`)
	return log
}

func stubDeleteStorage(t *testing.T, path string) {
	t.Helper()
	stubStorageReady(t, storageAccess{Path: path, Total: 1 << 40, Available: 1 << 40})
}

// seedInterruptedDelete journals a VM and a wipe delete left in stage by an agent that died.
func seedInterruptedDelete(t *testing.T, stage string) (*ManagedEngine, protocol.Command, string) {
	t.Helper()
	vm := managedTestVM()
	vm.MediaID = ""
	disk := filepath.Join(t.TempDir(), "nex/vms", vm.Folder, "disk-0.qcow2")
	storageRoot := filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(disk))))
	stubDeleteStorage(t, storageRoot)
	if err := os.MkdirAll(filepath.Dir(disk), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(disk, []byte("guest-data"), 0600); err != nil {
		t.Fatal(err)
	}
	e := NewManaged(filepath.Join(t.TempDir(), "state"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	create := protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &vm}
	storage := protocol.StorageRegistration{ID: "s", ClusterID: vm.ClusterID, HostID: vm.HostID, Path: storageRoot, Kind: protocol.StorageKindLocal}
	del := protocol.Command{OperationID: "del-1", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, DeleteDisks: true}}
	for _, j := range []managedJournal{
		{Command: protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &storage}, Result: protocol.Result{OperationID: "storage-1", Status: "succeeded"}},
		{Command: create, Result: protocol.Result{OperationID: create.OperationID, Status: "succeeded"}, Stage: "defined", Disks: []string{disk}, Targets: []string{"vda"}, MediaTarget: "sda"},
	} {
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.save(managedJournal{
		Command: del, Result: protocol.Result{OperationID: del.OperationID, Status: "needs_attention", Error: "interrupted"},
		Stage: stage, Retained: []string{disk},
	}); err != nil {
		t.Fatal(err)
	}
	return e, del, disk
}

func assertDeleteSettled(t *testing.T, e *ManagedEngine, disk string) {
	t.Helper()
	if _, err := os.Stat(disk); !os.IsNotExist(err) {
		t.Fatalf("disk the operator asked to wipe survived: %v", err)
	}
	applied, _ := e.Applied(context.Background())
	if len(applied.VMs) != 0 || len(applied.DeletedVMs) != 1 {
		t.Fatalf("VM must be tombstoned once: %+v", applied)
	}
	js, _ := e.journals()
	for _, j := range js {
		if j.Command.OperationID == "del-1" && (j.Result.Status != "succeeded" || len(j.Retained) != 0) {
			t.Fatalf("interrupted delete not settled: %+v", j)
		}
	}
}

// An agent that dies after undefine (or mid-wipe) must finish the wipe when the delete
// is re-sent, rather than reporting the leftover disk as needs_attention forever.
func TestInterruptedWipeDeleteResumesOnResend(t *testing.T) {
	for _, c := range []struct {
		stage   string
		defined bool
	}{{"wiping", false}, {"undefining", false}, {"undefining", true}} {
		t.Run(c.stage, func(t *testing.T) {
			log := deleteResumeHost(t, c.defined)
			e, del, disk := seedInterruptedDelete(t, c.stage)
			r, err := e.Execute(context.Background(), del, nil)
			if err != nil || r.Status != "succeeded" {
				t.Fatalf("resent delete: %+v %v", r, err)
			}
			assertDeleteSettled(t, e, disk)
			calls, _ := os.ReadFile(log)
			if c.defined != strings.Contains(string(calls), "undefine") {
				t.Fatalf("undefine must run exactly when the domain is still defined: %q", calls)
			}
		})
	}
}

// A replaced Controller never re-sends the old operation; a new delete for the same VM
// settles the interrupted one instead of being refused as unresolved.
func TestNewDeleteSettlesInterruptedDelete(t *testing.T) {
	deleteResumeHost(t, false)
	e, del, disk := seedInterruptedDelete(t, "wiping")
	again := del
	again.OperationID = "del-2"
	r, err := e.Execute(context.Background(), again, nil)
	if err != nil || r.Status != "failed" || !strings.Contains(r.Error, "already deleted") {
		t.Fatalf("new delete: %+v %v", r, err)
	}
	assertDeleteSettled(t, e, disk)
}

// A still-defined domain that someone started must not be undefined by a resumed delete.
func TestInterruptedDeleteRefusesRunningDomain(t *testing.T) {
	vm := managedTestVM()
	fakeCommand(t, "virsh", `case "$3" in
domstate) echo running;;
list) echo `+vm.ID+`;;
*) exit 2;; esac`)
	e, del, disk := seedInterruptedDelete(t, "undefining")
	r, err := e.Execute(context.Background(), del, nil)
	if err != nil || r.Status != "needs_attention" || !strings.Contains(r.Error, "stop the VM") {
		t.Fatalf("resumed delete of a running domain: %+v %v", r, err)
	}
	if _, err := os.Stat(disk); err != nil {
		t.Fatal("refused resume must not touch disks")
	}
}

// Disks a wipe delete removed no longer block detaching their repository.
func TestWipedVMRetainedDisksAreNotStorageDependencies(t *testing.T) {
	vm := managedTestVM()
	storage := protocol.StorageRegistration{ID: "s", ClusterID: vm.ClusterID, HostID: vm.HostID, Path: "/srv/s"}
	update := vm
	update.Revision = 1
	del := func(wipe bool) []managedJournal {
		return []managedJournal{
			{Command: protocol.Command{Kind: "storage-register", Storage: &storage}, Result: protocol.Result{Status: "succeeded"}},
			{Command: protocol.Command{OperationID: "u", Kind: "vm-update", VM: &update}, Result: protocol.Result{Status: "succeeded"}, Retained: []string{"/srv/s/nex/vms/old.qcow2"}},
			{Command: protocol.Command{OperationID: "d", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, DeleteDisks: wipe}}, Result: protocol.Result{Status: "succeeded"}, Retained: []string{"/srv/s/nex/vms/disk-0.qcow2"}},
		}
	}
	if got := storageDependencies(del(true), "s"); len(got) != 0 {
		t.Fatalf("wiped disks still block detach: %v", got)
	}
	if got := storageDependencies(del(false), "s"); len(got) == 0 {
		t.Fatal("retained disks of a deleted VM must still block detach")
	}
}

// A new delete that keeps disks must never settle an interrupted delete by wiping
// them; the latest explicit operator choice cannot be overridden by an earlier request's.
func TestNewRetainDeleteRefusesInterruptedWipeDelete(t *testing.T) {
	deleteResumeHost(t, false)
	e, del, disk := seedInterruptedDelete(t, "wiping")
	again := del
	again.OperationID = "del-2"
	keep := *del.Delete
	keep.DeleteDisks = false
	again.Delete = &keep
	r, err := e.Execute(context.Background(), again, nil)
	if err != nil || r.Status != "failed" || !strings.Contains(r.Error, "disk choice") {
		t.Fatalf("retain delete over interrupted wipe: %+v %v", r, err)
	}
	if b, err := os.ReadFile(disk); err != nil || string(b) != "guest-data" {
		t.Fatalf("retain delete wiped the disk: %v", err)
	}
}

// A resumed delete persists its mid-way wiping stage while it is still running; that
// write must read pending, not a provisional needs_attention the operator would see as stuck.
func TestResumedDeleteMidwaySaveStaysPending(t *testing.T) {
	deleteResumeHost(t, false)
	e, del, disk := seedInterruptedDelete(t, "wiping")
	j, err := e.readJournal("del-1.json")
	if err != nil {
		t.Fatal(err)
	}
	j.Result.Status, j.Result.Error = "pending", ""
	if err = e.save(j); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(t.TempDir(), "midway.json")
	t.Setenv("VMHOST_STATE", e.stateDir)
	t.Setenv("VMHOST_SNAP", snap)
	r, err := e.Execute(context.Background(), del, nil)
	if err != nil || r.Status != "succeeded" {
		t.Fatalf("resent delete: %+v %v", r, err)
	}
	assertDeleteSettled(t, e, disk)
	b, err := os.ReadFile(snap)
	if err != nil {
		t.Fatal(err)
	}
	var mid managedJournal
	if err = json.Unmarshal(b, &mid); err != nil || mid.Stage != "wiping" || mid.Result.Status != "pending" {
		t.Fatalf("mid-way save must read pending at stage wiping: %s %v", b, err)
	}
}

func TestInterruptedDeleteWithNativeCBT(t *testing.T) {
	const checkpoint = "nex-cbt-owned"
	for _, tc := range []struct {
		name          string
		extra, bitmap string
		truncated     bool
		record, wipe  bool
		wantSuccess   bool
	}{
		{name: "keep disks", bitmap: checkpoint, record: true, wantSuccess: true},
		{name: "wipe disks", bitmap: checkpoint, record: true, wipe: true, wantSuccess: true},
		{name: "mixed inventory", bitmap: checkpoint, extra: "foreign", record: true},
		{name: "mixed whitespace", bitmap: checkpoint, extra: " \t", record: true},
		{name: "duplicate delimiter", bitmap: checkpoint, extra: checkpoint, record: true},
		{name: "missing terminator", bitmap: checkpoint, record: true, truncated: true},
		{name: "unproven Nex name", bitmap: checkpoint},
		{name: "mismatched bitmap", bitmap: "foreign", record: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, del, disk := seedInterruptedDelete(t, "undefining")
			del.Delete.DeleteDisks = tc.wipe
			if err := e.save(managedJournal{
				Command: del, Result: protocol.Result{OperationID: del.OperationID, Status: "needs_attention"},
				Stage: "undefining", Retained: []string{disk},
			}); err != nil {
				t.Fatal(err)
			}
			id := del.Delete.VMID
			if tc.record {
				seedBackupCheckpoint(t, e, id, checkpoint, disk)
			}
			log := filepath.Join(t.TempDir(), "undefine")
			t.Setenv("VMHOST_LOG", log)
			t.Setenv("VMHOST_CBT_DISK", disk)
			t.Setenv("VMHOST_CBT_EXTRA", tc.extra)
			t.Setenv("VMHOST_CBT_TRUNCATED", fmt.Sprint(tc.truncated))
			fakeCommand(t, "virsh", `case "$3" in
domstate) echo 'shut off';;
list) [ -f "$VMHOST_LOG" ] || echo '`+id+`';;
checkpoint-list)
  [ ! -f "$VMHOST_LOG.retired" ] || { echo; exit 0; }
  printf '%s\n' '`+checkpoint+`'
  if [ -n "$VMHOST_CBT_EXTRA" ]; then printf '%s\n' "$VMHOST_CBT_EXTRA"; fi
  if [ "$VMHOST_CBT_TRUNCATED" = false ]; then printf '\n'; fi;;
checkpoint-dumpxml)
  printf '<domaincheckpoint><name>%s</name><domain><uuid>%s</uuid><devices><disk device="disk" type="file"><source file="%s"/><target dev="vda"/></disk></devices></domain><disks><disk name="vda" checkpoint="bitmap" bitmap="%s"/></disks></domaincheckpoint>' "$5" "$4" "$VMHOST_CBT_DISK" '`+tc.bitmap+`';;
checkpoint-delete) [ "$5 $6" = "`+checkpoint+` --metadata" ] || exit 1; touch "$VMHOST_LOG.retired";;
undefine) [ -f "$VMHOST_LOG.retired" ] && [ "$5" = "--nvram" ] && [ "$#" = 5 ] || exit 1; echo "$*" > "$VMHOST_LOG"; exit 1;;
*) exit 2;; esac`)
			// The first undefine loses its reply. Retry must observe the absent
			// domain and finish using the original disk choice.
			r, err := e.Execute(context.Background(), del, nil)
			if err != nil || r.Status != "needs_attention" {
				t.Fatalf("first result: %+v, %v", r, err)
			}
			if !tc.wantSuccess {
				if fileExists(log) || fileExists(log+".retired") {
					t.Fatal("unproven metadata or definition removed")
				}
			} else {
				r, err = e.Execute(context.Background(), del, nil)
				if err != nil || r.Status != "succeeded" {
					t.Fatalf("retry result: %+v, %v", r, err)
				}
				if _, err := os.Stat(e.checkpointJournal(id)); !os.IsNotExist(err) {
					t.Fatalf("checkpoint journal survived undefine: %v", err)
				}
				if _, err := os.Stat(e.diskGenerationPath(id)); !os.IsNotExist(err) {
					t.Fatalf("disk generation survived the delete: %v", err)
				}
			}
			data, err := os.ReadFile(disk)
			if tc.wipe {
				if !os.IsNotExist(err) {
					t.Fatalf("disk survived wipe: %v", err)
				}
			} else if err != nil || string(data) != "guest-data" {
				t.Fatalf("disk contents changed: %q, %v", data, err)
			}
		})
	}
}

// Deleting a VM with its disks on NFS also removes its sanlock lease file: the VM is shut off
// and undefined, so libvirt holds no lease on it. A delete that keeps the disks keeps the file.
func TestManagedDeleteWithDisksRemovesNFSLeaseFile(t *testing.T) {
	for _, wipe := range []bool{false, true} {
		t.Run(fmt.Sprint(wipe), func(t *testing.T) {
			vm := managedTestVM()
			vm.MediaID = ""
			setForTest(t, &storageMountRoot, t.TempDir())
			storageRoot := filepath.Join(storageMountRoot, "s")
			disk := filepath.Join(storageRoot, "nex/vms", vm.Folder, "disk-0.qcow2")
			lease, err := SanlockVMResourcePath(storageRoot, vm.ID, "s")
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{disk, lease} {
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			stubStorageReady(t, storageAccess{Path: storageRoot, Total: 1 << 40, Available: 1 << 40})
			fakeCommand(t, "virsh", `case "$3" in
domstate) echo 'shut off';;
list) ;;
snapshot-list) ;;
checkpoint-list) printf '\n';;
undefine) exit 0;;
*) exit 2;; esac`)
			dir := filepath.Join(t.TempDir(), "state")
			e := managedTestEngine(dir)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			storage := protocol.StorageRegistration{ID: "s", ClusterID: vm.ClusterID, HostID: vm.HostID, Name: "nfs", Kind: protocol.StorageKindNFS, Generation: 1,
				Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export"}}}
			create := protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &vm}
			for _, j := range []managedJournal{
				{Command: protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &storage}, Result: protocol.Result{OperationID: "storage-1", Status: "succeeded"}},
				{Command: create, Result: protocol.Result{OperationID: create.OperationID, Status: "succeeded"}, Stage: "defined", Disks: []string{disk}, Targets: []string{"vda"}, MediaTarget: "sda"},
			} {
				if err := e.save(j); err != nil {
					t.Fatal(err)
				}
			}
			del := protocol.Command{OperationID: "del", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, DeleteDisks: wipe}}
			if r, err := e.Execute(context.Background(), del, nil); err != nil || r.Status != "succeeded" {
				t.Fatalf("delete: %+v %v", r, err)
			}
			if _, err := os.Stat(lease); os.IsNotExist(err) != wipe {
				t.Fatalf("delete_disks=%v: lease file stat = %v", wipe, err)
			}
		})
	}
}

// The wipe covers every revision's disks, so the lease of a repository only an earlier
// revision used goes too.
func TestRemoveVMLeaseFilesCoversEveryRevision(t *testing.T) {
	setForTest(t, &storageMountRoot, t.TempDir())
	vm := managedTestVM()
	var js []managedJournal
	var leases []string
	for i, id := range []string{"old", "new"} {
		storage := protocol.StorageRegistration{ID: id, Kind: protocol.StorageKindNFS}
		revision := vm
		revision.Revision = i
		revision.Disks = []protocol.VMDisk{{StorageID: id}}
		js = append(js,
			managedJournal{Command: protocol.Command{Kind: "storage-register", Storage: &storage}, Result: protocol.Result{Status: "succeeded"}},
			managedJournal{Command: protocol.Command{Kind: "vm-update", VM: &revision}, Result: protocol.Result{Status: "succeeded"}})
		lease, err := SanlockVMResourcePath(filepath.Join(storageMountRoot, id), vm.ID, id)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(lease), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(lease, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		leases = append(leases, lease)
	}
	if err := removeVMLeaseFiles(js, vm.ID); err != nil {
		t.Fatal(err)
	}
	for _, lease := range leases {
		if _, err := os.Stat(lease); !os.IsNotExist(err) {
			t.Fatalf("lease %s must be removed: %v", lease, err)
		}
	}
}

// Wiping removes the folders it empties up to the VM's own folder: a released retained/<op>/
// leaves no empty retained/ behind, and nex/vms itself always stays.
func TestWipeManagedDisksRemovesEmptiedFoldersUpToTheVMFolder(t *testing.T) {
	vms := filepath.Join(t.TempDir(), "nex/vms")
	disk := filepath.Join(vms, "guest-1", "disk-0.qcow2")
	original := filepath.Join(vms, "guest-1", "retained", "op-1", "disk-0.qcow2")
	for _, path := range []string{disk, original} {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := wipeManagedDisks(context.Background(), []string{original}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(vms, "guest-1", "retained")); !os.IsNotExist(err) {
		t.Fatalf("empty retained folder must be removed: %v", err)
	}
	if _, err := os.Stat(disk); err != nil {
		t.Fatalf("the VM's live disk must stay: %v", err)
	}
	if err := wipeManagedDisks(context.Background(), []string{disk}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(vms, "guest-1")); !os.IsNotExist(err) {
		t.Fatalf("empty VM folder must be removed: %v", err)
	}
	if _, err := os.Stat(vms); err != nil {
		t.Fatalf("nex/vms must stay: %v", err)
	}
}
