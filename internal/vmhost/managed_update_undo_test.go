// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// An edit that fails halfway is undone at once and gives the reason, so the VM can be edited again
// straight away. Before, the VM stayed locked and every later edit was refused.
func TestFailedEditIsUndoneAtOnce(t *testing.T) {
	ctx := context.Background()
	const answered = `echo '2026-10-16 02:59:39.706+0000: 1: error : virNetClientProgramDispatchError:170 : no room' >&2; echo 'error: no room' >&2; exit 1`
	const lost = `echo 'error: Disconnected from qemu:///system due to keepalive timeout' >&2; exit 1`
	nic := func(id, mac string) protocol.VMNIC {
		return protocol.VMNIC{ID: id, NetworkID: "net-libvirt", Model: "virtio", MAC: mac}
	}
	first := nic("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "52:54:00:aa:bb:c1")
	second := nic("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "52:54:00:aa:bb:c2")
	addDisk := func(vm *protocol.VMCreateSpec) {
		vm.Disks = append(vm.Disks, protocol.VMDisk{StorageID: vm.Disks[0].StorageID, Name: "data", SizeGiB: 1, Bus: "virtio", Thin: true, Cache: "none"})
	}
	for _, tc := range []struct {
		name, state string
		edit        func(*protocol.VMCreateSpec)
		virsh       string // cases that come before the simulated libvirt's own
		qemuImg     bool   // creating a disk fails
		diskAdded   bool   // the disk was added before the next step failed
		want        string // status right after the failure
		reason      string
		held        string // status once the host answers again; before that Core must not touch the VM
	}{
		{name: "disk not created, stopped", state: "shut off", edit: addDisk, qemuImg: true, want: "failed", reason: "disk data could not be created"},
		{name: "disk not created, running", state: "running", edit: addDisk, qemuImg: true, want: "failed", reason: "disk data could not be created"},
		{name: "disk saved, stopped", state: "shut off", edit: addDisk, diskAdded: true,
			virsh: `*' autostart '*) exit 1;;`, want: "failed", reason: "could not turn off libvirt autostart"},
		{name: "thread add answered but thread absent", state: "running", edit: addDisk,
			virsh: `*' iothreadadd '*) exit 0;;`, want: "failed", reason: "cannot confirm the running VM's disk I/O thread"},
		// The disk can already contain guest data when the next command fails.
		{name: "disk attached, running", state: "running", edit: addDisk, diskAdded: true,
			virsh: `*' iothreadadd '*) sed -i -e 's|<iothreads>1</iothreads>|<iothreads>2</iothreads>|' -e "s|</iothreadids>|<iothread id=\"$5\"></iothread></iothreadids>|" DOMAIN;;
*' attach-device '*) { sed '/<\/devices>/,$d' DOMAIN; cat "$5"; echo '</devices>'; sed '1,/<\/devices>/d' DOMAIN; } > DOMAIN.new && mv DOMAIN.new DOMAIN;;
*' detach-device '*) touch DOMAIN.detach; cp DOMAIN.before DOMAIN;;
*' autostart '*) exit 1;;`, want: "needs_attention", reason: "could not turn off libvirt autostart"},
		{name: "saved, then not confirmed", state: "shut off", edit: func(vm *protocol.VMCreateSpec) { vm.Memory.SizeMiB *= 2 },
			virsh: `*' autostart '*) exit 1;;`, want: "failed", reason: "could not turn off libvirt autostart"},
		{name: "rename refused", state: "shut off", edit: func(vm *protocol.VMCreateSpec) { vm.Name = "renamed" },
			virsh: `*' domrename '*) ` + answered + `;;`, want: "failed", reason: "The host said: no room"},
		{name: "TPM added, not saved", state: "shut off", edit: func(vm *protocol.VMCreateSpec) { vm.Boot.TPM = protocol.TPM20 },
			virsh: `*' define '*) ` + answered + `;;`, want: "failed", reason: "The host said: no room"},
		// The saved settings lose the adapter first; the guest gives it up only when asked again.
		{name: "one of two adapters attached", state: "running", edit: func(vm *protocol.VMCreateSpec) { vm.NICs = append(vm.NICs, first, second) },
			virsh: `*' net-list '*) echo default;;
*' attach-device '*) if grep -q bb:c2 "$5"; then ` + answered + `; fi; { sed '/<\/devices>/,$d' DOMAIN; cat "$5"; echo '</devices>'; sed '1,/<\/devices>/d' DOMAIN; } > DOMAIN.new && cp DOMAIN.new DOMAIN.live && mv DOMAIN.new DOMAIN;;
*' detach-device '*' --live '*) grep -q bb:c1 "$5" && cp DOMAIN.before DOMAIN.live;;
*' detach-device '*) cp DOMAIN.before DOMAIN; ` + answered + `;;
*' --inactive '*) cat DOMAIN;;
*' dumpxml '*) cat DOMAIN.live;;`, want: "failed", reason: "The host said: no room"},
		{name: "no answer", state: "running", edit: func(vm *protocol.VMCreateSpec) { vm.NICs = append(vm.NICs, first) },
			virsh: `*' net-list '*) echo default;;
*' attach-device '*) ` + lost + `;;`, want: "needs_attention", reason: "refused to attach"},
		{name: "libvirt still busy", state: "running", edit: addDisk, qemuImg: true,
			virsh: `*' dommemstat '*) ` + answered + `;;`, want: "needs_attention", reason: "disk data could not be created", held: "failed"},
		// The guest may use the new adapter by now, so it is not taken back.
		{name: "applied without an answer", state: "running", edit: func(vm *protocol.VMCreateSpec) { vm.NICs = append(vm.NICs, first) },
			virsh: `*' net-list '*) echo default;;
*' attach-device '*) { sed '/<\/devices>/,$d' DOMAIN; cat "$5"; echo '</devices>'; sed '1,/<\/devices>/d' DOMAIN; } > DOMAIN.new && mv DOMAIN.new DOMAIN; ` + lost + `;;
*' detach-device '*) cp DOMAIN.before DOMAIN;;
*' dominfo '*) exit 1;;`, want: "needs_attention", reason: "refused to attach", held: "succeeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
			network := protocol.NetworkRegistration{ID: "net-libvirt", ClusterID: "cluster-1", HostID: "host-1", Name: "Libvirt", Kind: "network", Source: "default"}
			if err := env.engine.save(managedJournal{Command: protocol.Command{OperationID: "network", Kind: "network-register", Network: &network}, Stage: "registered", Result: protocol.Result{OperationID: "network", Status: "succeeded", ObservedAt: time.Now().UTC()}}); err != nil {
				t.Fatal(err)
			}
			vm := createSpec(env.repoID, "off", "")
			if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
				t.Fatalf("create = %+v, %v", r, err)
			}
			domain := filepath.Join(env.domainDir, vm.ID+".xml")
			// Libvirt writes one element per line, which the simulated attach relies on.
			before := strings.ReplaceAll(readTestFile(t, domain), "</devices>", "\n</devices>\n")
			// It also gives every device an address, which must survive: a guest names its adapters by it.
			const address = `<address type="pci" domain="0x0000" bus="0x07" slot="0x00" function="0x0"></address>`
			before = strings.Replace(before, "</disk>", address+"</disk>", 1)
			before = strings.Replace(before, "</devices>", `<controller type="pci" index="9"><target chassis="9" port="0x18"/></controller></devices>`, 1)
			for _, path := range []string{domain, domain + ".before", domain + ".live"} {
				if err := os.WriteFile(path, []byte(before), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(env.domainDir, vm.ID+".state"), []byte(tc.state), 0600); err != nil {
				t.Fatal(err)
			}
			broken := filepath.Join(t.TempDir(), "broken")
			if err := os.WriteFile(broken, nil, 0600); err != nil {
				t.Fatal(err)
			}
			virsh, err := exec.LookPath("virsh")
			if err != nil {
				t.Fatal(err)
			}
			if tc.virsh != "" {
				fakeCommand(t, "virsh", `if [ -e '`+broken+`' ]; then case " $* " in `+strings.ReplaceAll(tc.virsh, "DOMAIN", domain)+` *) exec '`+virsh+`' "$@";; esac; else exec '`+virsh+`' "$@"; fi`)
			}
			if tc.qemuImg {
				image, err := exec.LookPath("qemu-img")
				if err != nil {
					t.Fatal(err)
				}
				fakeCommand(t, "qemu-img", `[ "$1" != create ] || [ ! -e '`+broken+`' ] || exit 1; exec '`+image+`' "$@"`)
			}
			next := vm
			next.Revision++
			next.Disks, next.NICs = slices.Clone(vm.Disks), slices.Clone(vm.NICs)
			tc.edit(&next)
			edit := protocol.Command{OperationID: "edit", Kind: "vm-update", VM: &next}
			var r protocol.Result
			if len(next.NICs) == len(vm.NICs) {
				r, err = env.engine.Execute(ctx, edit, nil)
			} else {
				asked, raw := edit, next
				raw.NICs = slices.Clone(next.NICs)
				for i := len(vm.NICs); i < len(raw.NICs); i++ {
					raw.NICs[i].ID, raw.NICs[i].MAC = "", ""
				}
				asked.VM, asked.NormalizeNICs, edit.NormalizeNICs = &raw, true, true
				if _, err := env.engine.ReserveVMNormalization(ctx, asked); err != nil {
					t.Fatal(err)
				}
				r, err = env.engine.ExecuteNormalized(ctx, asked, edit, nil)
			}
			if err != nil || r.Status != tc.want || !strings.Contains(r.Error, tc.reason) || strings.Contains(r.Error, "%!") {
				t.Fatalf("edit = %+v, %v; want %s with %q", r, err, tc.want, tc.reason)
			}
			if tc.diskAdded {
				folder := storageVMFolder(env.repoRoot, vm)
				if tc.state == "running" {
					disk := filepath.Join(folder, "disk-1.qcow2")
					if fileExists(domain+".detach") || !strings.Contains(readTestFile(t, domain), disk) || !fileExists(disk) {
						t.Fatal("Core took back a disk the guest could be using")
					}
					return
				}
				edit.OperationID = "retry"
				if r, err := env.engine.Execute(ctx, edit, nil); err != nil || r.Status != "failed" || !strings.Contains(r.Error, tc.reason) {
					t.Fatalf("retry = %+v, %v", r, err)
				}
				files, err := filepath.Glob(filepath.Join(folder, "disk-*.qcow2"))
				if err != nil || len(files) != 1 || filepath.Base(files[0]) != "disk-0.qcow2" {
					t.Fatalf("disks left after failed edits = %v, %v", files, err)
				}
			}
			if tc.want == "needs_attention" {
				// Nobody has to do anything: Core looks again a minute later.
				lookAgain := func() string {
					j, err := env.engine.readJournal("edit.json")
					if err != nil {
						t.Fatal(err)
					}
					j.Result.ObservedAt = time.Now().UTC().Add(-2 * time.Minute)
					if err := env.engine.save(j); err != nil {
						t.Fatal(err)
					}
					env.engine.Applied(ctx)
					if j, err = env.engine.readJournal("edit.json"); err != nil {
						t.Fatal(err)
					}
					return j.Result.Status
				}
				status := lookAgain()
				if tc.held != "" {
					if status != "needs_attention" {
						t.Fatalf("the edit was settled as %s while its outcome was unknown", status)
					}
					if err := os.Remove(broken); err != nil {
						t.Fatal(err)
					}
					if status = lookAgain(); status != tc.held {
						t.Fatalf("the edit is %s, want %s", status, tc.held)
					}
				}
				if status == "succeeded" {
					if !strings.Contains(readTestFile(t, domain), first.MAC) {
						t.Fatal("the VM lost the adapter it was given")
					}
					return
				}
			}
			if _, err := env.engine.FailedVMUpdateEvidence(ctx, vm.ID, "edit", next); err != nil {
				t.Fatalf("the master cannot release the VM: %v", err)
			}
			created, err := env.engine.readJournal("create.json")
			if err != nil {
				t.Fatal(err)
			}
			if err := previousSettingsSaved(ctx, created); err != nil {
				t.Fatalf("the VM is not on its previous settings: %v", err)
			}
			if readTestFile(t, domain) != before {
				t.Fatal("the VM's original XML changed")
			}
			if strings.Contains(readTestFile(t, domain+".live"), first.MAC) {
				t.Fatal("the running VM still has the new adapter")
			}
			if err := os.Remove(broken); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(env.domainDir, vm.ID+".state"), []byte("shut off"), 0600); err != nil {
				t.Fatal(err)
			}
			again := vm
			again.Revision++
			again.Memory.SizeMiB += 512
			if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "again", Kind: "vm-update", VM: &again}, nil); err != nil || r.Status != "succeeded" {
				t.Fatalf("the next edit = %+v, %v", r, err)
			}
			if next.Boot.TPM != vm.Boot.TPM {
				retry := again
				retry.Revision++
				retry.Boot.TPM = next.Boot.TPM
				if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "retry", Kind: "vm-update", VM: &retry}, nil); err != nil || r.Status != "succeeded" {
					t.Fatalf("adding the TPM again = %+v, %v", r, err)
				}
			}
		})
	}
}

func TestFailedEditCannotClaimExistingTPM(t *testing.T) {
	ctx := context.Background()
	env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
	vm := createSpec(env.repoID, "off", "")
	if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("create = %+v, %v", r, err)
	}
	path := filepath.Join(storageVMFolder(env.repoRoot, vm), "tpm.img")
	if err := os.WriteFile(path, []byte("existing state"), 0600); err != nil {
		t.Fatal(err)
	}
	vm.Revision++
	vm.Boot.TPM = protocol.TPM20
	for _, id := range []string{"edit", "retry"} {
		r, err := env.engine.Execute(ctx, protocol.Command{OperationID: id, Kind: "vm-update", VM: &vm}, nil)
		if err != nil || r.Status != "failed" || !strings.Contains(r.Error, "already exists") || readTestFile(t, path) != "existing state" {
			t.Fatalf("%s must leave an existing TPM alone: %+v, %v", id, r, err)
		}
	}
}

// Libvirt can change only the guest's devices and then refuse the persistent change.
func TestLiveEditUndoChecksTheGuest(t *testing.T) {
	vm := managedTestVM()
	disks := []string{"/disk"}
	nets := []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}
	domain, err := testDomainXML(vm, nets, disks, "/previous.iso")
	if err != nil {
		t.Fatal(err)
	}
	targets, _, _ := managedTargets(vm)
	before := managedJournal{Command: protocol.Command{Kind: "vm-create", VM: &vm}, Domain: domain, Disks: disks, Targets: targets, MediaPath: "/previous.iso"}
	t.Setenv("SAVED", string(domain))
	fakeCommand(t, "virsh", `case "$3" in
dommemstat) ;;
dumpxml) if [ "$5" = --inactive ]; then echo "$SAVED"; else echo "$LIVE"; fi;;
*) exit 1;;
esac`)
	e := NewManaged(t.TempDir())
	for _, change := range []string{"tray", "adapter"} {
		t.Run(change, func(t *testing.T) {
			next := vm
			iso := "/previous.iso"
			if change == "tray" {
				next.MediaID, iso = "new", "/new.iso"
			} else {
				next.NICs = nil
			}
			changed, err := testDomainXML(next, nets[:len(next.NICs)], disks, iso)
			if err != nil {
				t.Fatal(err)
			}
			edit := managedJournal{Domain: changed}
			t.Setenv("LIVE", string(changed))
			if err := e.restoreRunning(context.Background(), before, edit); err == nil {
				t.Fatal("released an edit still visible to the guest")
			}
			t.Setenv("LIVE", string(domain))
			if err := e.restoreRunning(context.Background(), before, edit); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestEditCleanupResumesWithoutReplaying(t *testing.T) {
	ctx := context.Background()
	env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
	vm := createSpec(env.repoID, "off", "")
	if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("create = %+v, %v", r, err)
	}
	j, err := env.engine.readJournal("create.json")
	if err != nil {
		t.Fatal(err)
	}
	vm.Revision++
	vm.Boot.TPM = protocol.TPM20
	path := managedTPMContainerPath(vm, j.Disks)
	if err := CreateEmptyFile(path); err != nil {
		t.Fatal(err)
	}
	a, err := ArtifactIdentity(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	j.Command = protocol.Command{OperationID: "edit", Kind: "vm-update", VM: &vm}
	j.Result = protocol.Result{OperationID: "edit", Status: "needs_attention"}
	j.Stage, j.EditArtifacts = editCleanupStage, []OwnedArtifact{a}
	if err := env.engine.save(j); err != nil {
		t.Fatal(err)
	}
	t.Run("offline", func(t *testing.T) {
		setForTest(t, &managedStorageReadyFn, func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
			return storageAccess{}, os.ErrNotExist
		})
		if r, err := env.engine.Execute(WithFinishUpdate(ctx, true), j.Command, nil); err != nil || r.Status != "needs_attention" || !fileExists(path) {
			t.Fatalf("cleanup with unavailable storage = %+v, %v", r, err)
		}
	})
	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if r, err := env.engine.Execute(WithFinishUpdate(ctx, true), j.Command, nil); err != nil || r.Status != "failed" || readTestFile(t, path) != "replacement" {
		t.Fatalf("resumed cleanup = %+v, %v", r, err)
	}
}
