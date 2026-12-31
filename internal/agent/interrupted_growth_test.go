// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// interruptedGrowth is a stopped VM of a single-host master, its first disk grown by an edit that
// stopped before the VM's definition was saved. The cluster's record holds the VM for that edit.
func interruptedGrowth(t *testing.T, sizeBytes uint64) (*Store, *vmhost.ManagedEngine, protocol.Command, string) {
	t.Helper()
	ctx := context.Background()
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	t.Cleanup(vmhost.KVMDeviceForTests(os.DevNull))
	domains := t.TempDir()
	backupStubTool(t, "virsh", `shift 2
echo "$*" >> '`+domains+`/log'
D='`+domains+`/domain.xml'
case "$1" in
list) [ ! -e "$D" ] || case "$*" in *--uuid*) echo `+labVMA+`;; *) sed -n 's:.*<name>\(.*\)</name>.*:\1:p' "$D";; esac;;
domstate) echo "${NEX_TEST_STATE:-shut off}";;
dominfo) echo 'Autostart: disable';;
dumpxml) cat "$D";;
define) cp "$2" "$D";;
checkpoint-list) echo;;
domcapabilities) echo '<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><os supported="yes"/></domainCapabilities>';;
esac`)
	backupStubTool(t, "qemu-img", `for last do :; done
case "$1" in
info) case "$*" in *--backing-chain*) printf '[{"filename":"%s","format":"qcow2","virtual-size":%s}]' "$last" "$(cat "$last")";; *) printf '{"format":"qcow2","virtual-size":%s}' "$(cat "$last")";; esac;;
create) for path do case "$path" in *.qcow2) echo 1073741824 > "$path";; esac; done;;
resize) for path do case "$path" in *.qcow2) echo "$last" > "$path";; esac; done;;
esac`)

	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
	vm := labLocalSpec(t, s, labVMA)
	vm.Revision, vm.Disks[0].SizeGiB = 0, 1
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if r, err := engine.Execute(ctx, protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("create = %+v, %v", r, err)
	}
	vm, err := engine.VMDefinition(vm.ID)
	if err != nil {
		t.Fatal(err)
	}
	next := vm
	next.Revision++
	next.Memory.SizeMiB = 1024
	next.Disks = append([]protocol.VMDisk(nil), vm.Disks...)
	next.Disks[0].SizeGiB = 2
	edit := protocol.Command{OperationID: "edit-1", Kind: "vm-update", VM: &next}
	record := clusterVMRecord{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: "host-a", State: "stopped", Epoch: 1, Spec: vm}
	if err := reserveClusterVMUpdate(&record, "host-a", edit.OperationID, next); err != nil {
		t.Fatal(err)
	}
	writeClusterVMRecord(t, s, record)

	created, err := os.ReadFile(filepath.Join(s.dir, vmhost.JournalDir, "create-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var journal map[string]any
	if err := json.Unmarshal(created, &journal); err != nil {
		t.Fatal(err)
	}
	disk := journal["disks"].([]any)[0].(string)
	domain, err := os.ReadFile(filepath.Join(domains, "domain.xml"))
	if err != nil {
		t.Fatal(err)
	}
	journal["command"], journal["stage"], journal["domain"] = edit, "allocating", []byte(strings.ReplaceAll(string(domain), ">512<", ">1024<"))
	journal["result"] = protocol.Result{OperationID: edit.OperationID, Status: "needs_attention", Error: "the edit was interrupted"}
	b, err := json.Marshal(journal)
	if err == nil {
		err = os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "edit-1.json"), b, 0600)
	}
	if err == nil {
		err = os.WriteFile(disk, []byte(fmt.Sprint(sizeBytes)), 0600)
	}
	if err == nil {
		err = os.Remove(filepath.Join(domains, "log"))
	}
	if err != nil {
		t.Fatal(err)
	}
	return s, engine, edit, filepath.Join(domains, "log")
}

func requireGrowthFinished(t *testing.T, s *Store, edit protocol.Command, log string) {
	t.Helper()
	record := mustLoadClusterVMs(t, s).VMs[edit.VM.ID]
	if record.PendingUpdate != nil || !clusterVMRecordMatchesSpec(record, *edit.VM) || record.State != "stopped" {
		t.Fatalf("the cluster still holds the VM for the edit: %+v", record)
	}
	calls, err := os.ReadFile(log)
	if err != nil || !strings.Contains(string(calls), "define ") || strings.Contains(string(calls), "\nstart ") {
		t.Fatalf("finishing the edit ran %q, %v", calls, err)
	}
}

// A single-host master finishes its own edit that was interrupted after the disk grew, and the
// cluster's record lets the VM go.
func TestInterruptedGrowthIsFinishedForAClusterVM(t *testing.T) {
	s, engine, edit, calls := interruptedGrowth(t, 2<<30)
	finishInterruptedGrowths(context.Background(), s, engine, map[string]growthRetry{})
	requireGrowthFinished(t, s, edit, calls)
}

// What Core cannot prove waits for the operator, whose same edit again finishes it. Any other
// edit is still refused.
func TestSameEditAgainFinishesAnInterruptedGrowth(t *testing.T) {
	ctx := context.Background()
	s, engine, edit, calls := interruptedGrowth(t, 3<<29)
	finishInterruptedGrowths(ctx, s, engine, map[string]growthRetry{})
	if record := mustLoadClusterVMs(t, s).VMs[edit.VM.ID]; record.PendingUpdate == nil {
		t.Fatal("a disk of another size was taken as proof")
	}
	other := *edit.VM
	other.Memory.SizeMiB += 1024
	if r, err := runManagedCommand(ctx, engine, s, protocol.Command{OperationID: "edit-2", Kind: "vm-update", VM: &other}); err != nil || r.Status == "succeeded" {
		t.Fatalf("another edit = %+v, %v", r, err)
	}
	again := protocol.Command{OperationID: "edit-3", Kind: "vm-update", VM: edit.VM}
	t.Setenv("NEX_TEST_STATE", "running")
	if r, err := runManagedCommand(ctx, engine, s, again); err != nil || r.Status != "failed" || !strings.Contains(r.Error, "stop the VM first to change") {
		t.Fatalf("the same edit with the VM running = %+v, %v", r, err)
	}
	t.Setenv("NEX_TEST_STATE", "shut off")
	// The answer may be lost, so the request can come again after it was done.
	for delivery := 1; delivery <= 2; delivery++ {
		if r, err := runManagedCommand(ctx, engine, s, again); err != nil || r.Status != "succeeded" || r.OperationID != "edit-3" {
			t.Fatalf("the same edit again, delivery %d = %+v, %v", delivery, r, err)
		}
	}
	again.VM = &other
	if r, err := runManagedCommand(ctx, engine, s, again); err != nil || r.Status != "failed" {
		t.Fatalf("another edit under a used operation ID = %+v, %v", r, err)
	}
	requireGrowthFinished(t, s, edit, calls)
}

// An edit libvirt keeps refusing is not tried again every tick, and a try that writes no disk does
// not make the VM's next backup a full one.
func TestRefusedInterruptedGrowthIsNotRepeatedEveryTick(t *testing.T) {
	ctx := context.Background()
	s, engine, edit, calls := interruptedGrowth(t, 2<<30)
	virsh, err := exec.LookPath("virsh")
	if err != nil {
		t.Fatal(err)
	}
	backupStubTool(t, "virsh", `if [ "$3" = define ]; then echo "define refused" >> '`+calls+`'; exit 1; fi
exec '`+virsh+`' "$@"`)
	before, err := engine.DiskGeneration(edit.VM.ID)
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	attempts := func() int {
		b, err := os.ReadFile(calls)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(b), "define refused")
	}
	retries := map[string]growthRetry{}
	for range 4 {
		finishInterruptedGrowths(ctx, s, engine, retries)
	}
	if n := attempts(); n != 1 {
		t.Fatalf("four ticks tried the refused edit %d times", n)
	}
	retry := retries[edit.OperationID]
	retry.next = time.Time{}
	retries[edit.OperationID] = retry
	finishInterruptedGrowths(ctx, s, engine, retries)
	if n, again := attempts(), retries[edit.OperationID]; n != 2 || again.delay <= retry.delay {
		t.Fatalf("a due retry: %d tries in all, waits %v after %v", n, again.delay, retry.delay)
	}
	if n := strings.Count(logged.String(), "is not finished yet"); n != 1 {
		t.Fatalf("the same reason was logged %d times: %s", n, logged.String())
	}
	if after, err := engine.DiskGeneration(edit.VM.ID); err != nil || after != before {
		t.Fatalf("disk generation %d became %d, %v", before, after, err)
	}
}

// A change Core cannot look up in its saved tasks is not reported as failed: it may have been made.
func TestEditIsNotFailedWhileSavedTasksCannotBeRead(t *testing.T) {
	ctx := context.Background()
	s, engine, edit, _ := interruptedGrowth(t, 3<<29)
	again := protocol.Command{OperationID: "edit-3", Kind: "vm-update", VM: edit.VM}
	if r, err := runManagedCommand(ctx, engine, s, again); err != nil || r.Status != "succeeded" {
		t.Fatalf("the same edit again = %+v, %v", r, err)
	}
	// A folder in the task's place cannot be read as a task, whoever runs the test.
	other := filepath.Join(s.dir, vmhost.JournalDir, "create-1.json")
	if err := errors.Join(os.Rename(other, other+".aside"), os.Mkdir(other, 0o700)); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []protocol.Command{edit, again} {
		r, err := runManagedCommand(ctx, engine, s, cmd)
		if err == nil || r.Status != "needs_attention" || strings.Contains(r.Error, s.dir) {
			t.Fatalf("%s while a saved task cannot be read = %+v, %v", cmd.OperationID, r, err)
		}
	}
	if err := errors.Join(os.Remove(other), os.Rename(other+".aside", other)); err != nil {
		t.Fatal(err)
	}
	if r, err := runManagedCommand(ctx, engine, s, again); err != nil || r.Status != "succeeded" {
		t.Fatalf("once it can be read again = %+v, %v", r, err)
	}
}
