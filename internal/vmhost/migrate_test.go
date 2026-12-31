// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// migrationVirsh fakes the libvirt a move observes: the domain is defined while
// <dir>/<uuid> holds its state ("running" or "shut off"), and undefine removes it.
func migrationVirsh(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	fakeCommand(t, "virsh", `shift 2
case "$1" in
list) for f in `+dir+`/*; do [ -e "$f" ] && basename "$f"; done; exit 0 ;;
domstate) if [ -e `+dir+`/"$2" ]; then cat `+dir+`/"$2"; exit 0; fi; echo "error: failed to get domain '$2'" >&2; exit 1 ;;
undefine) rm -f `+dir+`/"$2"; exit 0 ;;
checkpoint-list) [ "$3" = "--name" ] && printf '\n'; exit $? ;;
esac
exit 1`)
	return dir
}

func migrationEngine(t *testing.T) *ManagedEngine {
	t.Helper()
	e := NewManaged(filepath.Join(t.TempDir(), JournalDir))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	return e
}

func saveMigrationJournal(t *testing.T, e *ManagedEngine, j managedJournal) {
	t.Helper()
	if j.Result.OperationID == "" {
		j.Result = protocol.Result{OperationID: j.Command.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}
	}
	if err := e.save(j); err != nil {
		t.Fatal(err)
	}
}

// The journal moves with the VM: the source exports the layout its journal records, the
// target records the same disks under one entry of its own, and the source archives every
// entry of the VM so it neither reports nor starts it again. Abort undoes only the arrival.
func TestMigrationJournalMovesWithTheVM(t *testing.T) {
	domains := migrationVirsh(t)
	ctx := context.Background()
	source, target := migrationEngine(t), migrationEngine(t)
	vm := managedTestVM()
	vm.HostID = "host-a"
	disk := "/var/lib/nex/storage/repo/nex/vms/" + vm.Folder + "/disk-0.qcow2"
	saveMigrationJournal(t, source, managedJournal{Command: protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &vm}, Stage: "defined",
		Disks: []string{disk}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb", Domain: []byte("<domain/>")})
	saveMigrationJournal(t, source, managedJournal{Command: protocol.Command{OperationID: "power-1", Kind: "vm-power",
		Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "start"}},
		Result: protocol.Result{OperationID: "power-1", Status: "pending", ObservedAt: time.Now().UTC()}})
	if _, err := source.MigrationLayout(ctx, vm.ID, false, ""); err == nil || !strings.Contains(err.Error(), "unresolved operation") {
		t.Fatalf("layout with an unresolved start = %v", err)
	}
	saveMigrationJournal(t, source, managedJournal{Command: protocol.Command{OperationID: "power-1", Kind: "vm-power",
		Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "start"}}})
	layout, err := source.MigrationLayout(ctx, vm.ID, false, "")
	if err != nil || len(layout.Disks) != 1 || layout.Disks[0] != disk || len(layout.DiskChains) != 1 || layout.DiskChains[0][0] != disk || layout.Targets[0] != "vda" {
		t.Fatalf("exported layout = %+v, %v", layout, err)
	}

	next := vm
	next.HostID, next.Revision = "host-b", vm.Revision+1
	if err := os.WriteFile(filepath.Join(domains, vm.ID), []byte("running"), 0600); err != nil {
		t.Fatal(err)
	}
	domain := []byte("<domain type='kvm'/>")
	if got, err := target.AdoptMigratedVM(ctx, "move-1", next, layout, domain, nil); err != nil || string(got) != string(domain) {
		t.Fatalf("adopt = %q, %v", got, err)
	}
	if got, err := target.AdoptMigratedVM(ctx, "move-1", next, layout, []byte("<other/>"), nil); err != nil || string(got) != string(domain) {
		t.Fatalf("a retried adoption recorded a second definition: %q, %v", got, err)
	}
	// The arrival starts the VM's disk generation here, so a later CBT point on this host can
	// be a parent; the retry is no new arrival.
	if generation, err := target.DiskGeneration(vm.ID); err != nil || generation != 1 {
		t.Fatalf("disk generation after the arrival = %d: %v", generation, err)
	}
	changed := next
	changed.Name = "renamed"
	if _, err := target.AdoptMigratedVM(ctx, "move-1", changed, layout, domain, nil); err == nil {
		t.Fatal("one move recorded two definitions")
	}
	if _, err := target.AdoptMigratedVM(ctx, "move-2", next, layout, domain, nil); err == nil {
		t.Fatal("a second move defined a VM this host already holds")
	}
	if current, err := target.VMDefinition(vm.ID); err != nil || current.HostID != "host-b" || current.Revision != next.Revision {
		t.Fatalf("target definition = %+v, %v", current, err)
	}

	// The guest still runs on the source: its definition is kept.
	if err := source.ReleaseMigratedVM(ctx, "move-1", vm.ID, false); err == nil {
		t.Fatal("released the definition of a running guest")
	}
	if err := os.Remove(filepath.Join(domains, vm.ID)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := source.ReleaseMigratedVM(ctx, "move-1", vm.ID, false); err != nil {
			t.Fatalf("release: %v", err)
		}
	}
	if _, err := source.VMDefinition(vm.ID); err == nil {
		t.Fatal("the source still defines the moved VM")
	}
	archived := migrationArchiveDir(source.stateDir, "move-1")
	for _, name := range []string{"create-1.json", "power-1.json"} {
		if _, err := os.Stat(filepath.Join(archived, name)); err != nil {
			t.Fatalf("%s was not archived: %v", name, err)
		}
	}

	if err := target.AbortMigratedVM(ctx, "move-1", vm.ID); err != nil {
		t.Fatalf("abort: %v", err)
	}
	if _, err := target.VMDefinition(vm.ID); err == nil {
		t.Fatal("abort left the arrival recorded")
	}
}

// Both arrivals consume the owner's existing backing chain. Native commands are simulated;
// the file identities, journaled repository identities and guest image contents are observed.
func TestMigrationPreservesSharedGuestDisks(t *testing.T) {
	for _, backend := range []string{"nfs", "shared-lvm"} {
		for _, live := range []bool{false, true} {
			t.Run(backend+"/"+map[bool]string{false: "stopped", true: "live"}[live], func(t *testing.T) {
				ctx := context.Background()
				source, target := migrationEngine(t), migrationEngine(t)
				vm := managedTestVM()
				vm.HostID, vm.NICs, vm.MediaID, vm.Boot.Firmware = "host-source", nil, "", "bios"
				repo := protocol.StorageRegistration{ID: vm.Disks[0].StorageID, ClusterID: vm.ClusterID, HostID: vm.HostID,
					Name: "Shared VM repository", Kind: protocol.StorageKindNFS, Generation: 7, Path: t.TempDir(),
					Source:   protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/vms"}},
					Identity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/vms", FilesystemID: "nfs4:42"}}}
				if backend == "shared-lvm" {
					repo = authoritySharedLVMStorage()
					repo.ID, repo.ClusterID, repo.HostID = vm.Disks[0].StorageID, vm.ClusterID, vm.HostID
				}
				head := filepath.Join(repo.Path, "nex/vms", vm.Folder, "current.qcow2")
				base := filepath.Join(repo.Path, "nex/vms", vm.Folder, "disk-0.qcow2")
				if backend == "shared-lvm" {
					head = lvmVolumePath(lvmTestVG, lvmVolumeName(vm.ID, "snap-current-vda"))
					base = lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0))
				}
				volumes := map[string]bool{filepath.Base(head): true, filepath.Base(base): true}
				calls := fakeLVM(t, volumes)
				lab := newSimLabHost(t, vm.ID)
				lab.addImage(base, "", map[int]int{0: 11, 1: 22})
				lab.addImage(head, base, map[int]int{1: 33, 2: 44})
				images := lab.load().Images
				var files []os.FileInfo
				if backend == "nfs" {
					for _, path := range []string{head, base} {
						info, err := os.Stat(path)
						if err != nil {
							t.Fatal(err)
						}
						files = append(files, info)
					}
				}
				for _, engine := range []*ManagedEngine{source, target} {
					registration := repo
					if engine == target {
						registration.HostID = "host-target"
					}
					request := registration
					request.Path, request.Identity = "", protocol.StorageIdentity{}
					command := protocol.Command{OperationID: "storage-shared", Kind: "storage-register", Storage: &request}
					if err := validateManaged(command); err != nil {
						t.Fatalf("invalid storage registration fixture: %v", err)
					}
					saveMigrationJournal(t, engine, managedJournal{Command: command, AppliedStorage: &registration})
				}
				setForTest(t, &managedStorageReadyFn, func(_ context.Context, got protocol.StorageRegistration, required uint64) (storageAccess, error) {
					if got.ID != repo.ID || got.Path != repo.Path || !reflect.DeepEqual(got.Identity, repo.Identity) || required != 0 {
						t.Fatalf("migration changed repository or reserved new disk capacity: %+v, required=%d", got, required)
					}
					return storageAccess{Path: repo.Path, Observed: repo.Identity, Health: "healthy"}, nil
				})
				targets, media, drivers := managedTargets(vm)
				domain, err := managedDomainXML(vm, nil, []string{head}, targets, media, "", drivers, "", "")
				if err != nil {
					t.Fatal(err)
				}
				if live && backend == "shared-lvm" {
					// The running source still has its 0.11.0-pre1 definition.
					domain = []byte(strings.Replace(string(domain), ` discard="unmap"`, "", 1))
				}
				saveMigrationJournal(t, source, managedJournal{Command: protocol.Command{OperationID: "create-shared", Kind: "vm-create", VM: &vm}, Stage: "defined",
					Disks: []string{head}, DiskChains: [][]string{{head, base}}, Targets: targets, MediaTarget: media, DriversTarget: drivers, Domain: domain})
				native := t.TempDir()
				t.Setenv("VMHOST_MOVE_NATIVE", native)
				if err := os.WriteFile(filepath.Join(native, "source.xml"), domain, 0600); err != nil {
					t.Fatal(err)
				}
				sourceLive, err := withoutConsoleChannel(domain)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(native, "source-live.xml"), sourceLive, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(native, "source.state"), []byte(map[bool]string{false: "shut off", true: "running"}[live]), 0600); err != nil {
					t.Fatal(err)
				}
				fakeCommand(t, "virsh", `shift 2
case "$1" in
list) if [ -e "$VMHOST_MOVE_NATIVE/source.state" ]; then echo '`+vm.ID+`'; fi ;;
dumpxml) cat "$VMHOST_MOVE_NATIVE/source.xml" ;;
detach-device) cp "$VMHOST_MOVE_NATIVE/source-live.xml" "$VMHOST_MOVE_NATIVE/source.xml" ;;
snapshot-list|autostart) ;;
checkpoint-list) printf '\n';;
dominfo) echo 'Autostart: disable' ;;
domstate)
  if [ -e "$VMHOST_MOVE_NATIVE/source.state" ]; then cat "$VMHOST_MOVE_NATIVE/source.state"
  else echo "error: failed to get domain '$2'" >&2; exit 1; fi ;;
undefine) rm "$VMHOST_MOVE_NATIVE/source.state" ;;
define) cp "$2" "$VMHOST_MOVE_NATIVE/target.xml"; echo 'shut off' > "$VMHOST_MOVE_NATIVE/target.state" ;;
migrate)
  while [ "$#" -gt 0 ]; do
    case "$1" in
    --copy-storage*|--migrate-disks) echo 'shared guest disks must not be transferred' >&2; exit 2 ;;
    --xml) cp "$2" "$VMHOST_MOVE_NATIVE/target-live.xml"; shift ;;
    --persistent-xml) cp "$2" "$VMHOST_MOVE_NATIVE/target.xml"; shift ;;
    esac
    shift
  done
  rm "$VMHOST_MOVE_NATIVE/source.state"
  echo running > "$VMHOST_MOVE_NATIVE/target.state" ;;
*) exit 2 ;;
esac`)
				layout, err := source.MigrationLayout(ctx, vm.ID, true, "")
				if err != nil {
					t.Fatal(err)
				}
				next := vm
				next.HostID, next.Revision = "host-target", vm.Revision+1
				if live {
					domain, err = target.MigrationDomainXML(ctx, next, layout)
					if err == nil {
						err = source.MigrateVMLive(ctx, vm.ID, "qemu+tls://192.0.2.20/system", "tcp://192.0.2.20", domain, "", nil)
					}
					if err != nil {
						t.Fatal(err)
					}
				} else {
					domain = nil
				}
				for range 2 {
					if _, err := target.AdoptMigratedVM(ctx, "move-shared", next, layout, domain, nil); err != nil {
						t.Fatal(err)
					}
				}
				if err := source.ReleaseMigratedVM(ctx, "move-shared", vm.ID, live); err != nil {
					t.Fatal(err)
				}
				if _, err := source.VMDefinition(vm.ID); err == nil {
					t.Fatal("the old host still owns the moved VM")
				}
				arrived, err := target.MigrationLayout(ctx, vm.ID, false, "")
				if err != nil || !reflect.DeepEqual(arrived.Spec, next) || !reflect.DeepEqual(arrived.Disks, layout.Disks) ||
					!reflect.DeepEqual(arrived.DiskChains, layout.DiskChains) || !slices.Equal(arrived.Targets, layout.Targets) {
					t.Fatalf("new owner's resource identity/layout changed: %+v, %v", arrived, err)
				}
				definitions := []string{"target.xml"}
				if live {
					definitions = append(definitions, "target-live.xml")
				}
				for _, name := range definitions {
					raw, err := os.ReadFile(filepath.Join(native, name))
					var observed managedDomain
					if err != nil || xml.Unmarshal(raw, &observed) != nil {
						t.Fatalf("target domain %s unavailable: %s, %v", name, raw, err)
					}
					var disks []string
					for _, disk := range observed.Devices.Disks {
						if disk.Device == "disk" {
							if (disk.Driver.Discard == "unmap") != (backend == "shared-lvm") {
								t.Fatalf("%s on %s has discard %q", name, backend, disk.Driver.Discard)
							}
							disks = append(disks, diskFile(disk))
						}
					}
					if !slices.Equal(disks, layout.Disks) {
						t.Fatalf("%s remapped shared disks: %q", name, disks)
					}
				}
				for _, engine := range []*ManagedEngine{source, target} {
					registration, err := engine.readJournal("storage-shared.json")
					want := repo
					if engine == target {
						want.HostID = next.HostID
					}
					if err != nil || registration.AppliedStorage == nil || !reflect.DeepEqual(*registration.AppliedStorage, want) {
						t.Fatalf("migration changed the repository registration: %+v, %v", registration.AppliedStorage, err)
					}
				}
				if got := lab.load().Images; !reflect.DeepEqual(got, images) {
					t.Fatalf("migration changed guest disk contents or allocated images: %+v, want %+v", got, images)
				}
				if len(volumes) != 2 || !volumes[filepath.Base(head)] || !volumes[filepath.Base(base)] {
					t.Fatalf("migration replaced shared volumes: %+v", volumes)
				}
				for _, call := range *calls {
					if strings.HasPrefix(call, "lvcreate ") || strings.HasPrefix(call, "lvremove ") {
						t.Fatalf("migration allocated or removed a shared volume: %s", call)
					}
				}
				if backend == "nfs" {
					entries, err := os.ReadDir(filepath.Dir(head))
					if err != nil || len(entries) != 2 {
						t.Fatalf("migration copied or removed guest files: %v, %v", entries, err)
					}
					for i, path := range []string{head, base} {
						info, err := os.Stat(path)
						if err != nil || !os.SameFile(files[i], info) {
							t.Fatalf("migration replaced guest file %s: %v", path, err)
						}
						if raw, err := os.ReadFile(path); err != nil || string(raw) != "sim image" {
							t.Fatalf("migration wrote guest file %s: %q, %v", path, raw, err)
						}
					}
				}
			})
		}
	}
}

func TestMigrationDomainStateSeparatesAbsentFromUnknown(t *testing.T) {
	domains := migrationVirsh(t)
	ctx := context.Background()
	id := managedTestVM().ID
	if state, err := MigrationDomainState(ctx, id); err != nil || state != "absent" {
		t.Fatalf("undefined domain = %q, %v", state, err)
	}
	if err := os.WriteFile(filepath.Join(domains, id), []byte("shut off"), 0600); err != nil {
		t.Fatal(err)
	}
	if state, err := MigrationDomainState(ctx, id); err != nil || state != "shut off" {
		t.Fatalf("defined domain = %q, %v", state, err)
	}
	fakeCommand(t, "virsh", "exit 1")
	if _, err := MigrationDomainState(ctx, id); err == nil {
		t.Fatal("an unanswering libvirt was read as an absent domain")
	}
}

// A live migration runs as long as its caller's context allows; the cap on every other native
// command would kill a large guest's transfer part way.
func TestMigrateVMLiveOutlastsTheNativeCommandCap(t *testing.T) {
	previous := commandCap
	commandCap = 50 * time.Millisecond
	t.Cleanup(func() { commandCap = previous })
	fakeCommand(t, "virsh", `case "$3" in dumpxml) echo '<domain/>' ;; snapshot-list) ;; *) sleep 0.3 ;; esac`)
	if _, err := run(context.Background(), "virsh", "list"); err == nil {
		t.Fatal("the fake transfer did not outlast the command cap")
	}
	if err := migrationEngine(t).MigrateVMLive(context.Background(), managedTestVM().ID, "qemu+tls://192.0.2.20/system", "tcp://192.0.2.20", []byte("<domain/>"), "", nil); err != nil {
		t.Fatalf("a migration longer than the command cap was cut off: %v", err)
	}
}

func TestMigrateVMLiveUsesTargetLiveAndPersistentDefinitions(t *testing.T) {
	capture := t.TempDir()
	fakeCommand(t, "virsh", `if [ "$3" = migrate ]; then printf '%s\n' "$@" > `+capture+`/args; fi
shift 2
case "$1" in
snapshot-list) ;;
dumpxml) echo '<domain><devices/></domain>' ;;
migrate)
  while [ "$#" -gt 0 ]; do
    case "$1" in
    --xml) cp "$2" `+capture+`/live.xml; shift ;;
    --persistent-xml) cp "$2" `+capture+`/persistent.xml; shift ;;
    esac
    shift
  done ;;
*) exit 2 ;;
esac`)
	e := migrationEngine(t)
	vmID := managedTestVM().ID
	destination, uri := "qemu+tls://192.0.2.20/system", "tcp://192.0.2.20"
	devices := `<interface type="bridge"><source bridge="target-bridge"/></interface><disk type="file"><source file="/shared/target.qcow2"/></disk><channel type="unix"><target name="org.qemu.guest_agent.0"/></channel>`
	clipboard := `<channel type="qemu-vdagent"><target type="virtio" name="com.redhat.spice.0"/></channel>`
	prefix := `<domain><metadata><target xmlns="urn:example:target">preserved</target></metadata><devices>`
	persistent := prefix + devices + clipboard + `</devices></domain>`
	if err := e.MigrateVMLive(context.Background(), vmID, destination, uri, []byte(persistent), "", nil); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(capture, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	livePath := filepath.Join(e.stateDir, "migrate-"+vmID+"-live.xml")
	persistentPath := filepath.Join(e.stateDir, "migrate-"+vmID+".xml")
	wantArgs := []string{"--connect", "qemu:///system", "migrate", "--live", "--p2p", "--tls", "--persistent", "--undefinesource",
		"--xml", livePath, "--persistent-xml", persistentPath, vmID, destination, uri}
	if got := strings.Split(strings.TrimSpace(read("args")), "\n"); !slices.Equal(got, wantArgs) {
		t.Fatalf("migration arguments = %q, want %q", got, wantArgs)
	}
	if got := read("live.xml"); got != prefix+devices+`</devices></domain>` {
		t.Fatalf("target live definition = %s", got)
	}
	if got := read("persistent.xml"); got != persistent {
		t.Fatalf("target persistent definition = %s", got)
	}
	for _, path := range []string{livePath, persistentPath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("temporary migration definition remains: %v", err)
		}
	}
}

// Disks that live on this host are copied by libvirt's incremental storage copy, only those listed.
func TestMigrateVMLiveCopiesTheListedDisks(t *testing.T) {
	capture := t.TempDir()
	fakeCommand(t, "virsh", `if [ "$3" = migrate ]; then printf '%s\n' "$@" > `+capture+`/args; fi
shift 2
case "$1" in
snapshot-list) ;;
dumpxml) echo '<domain><devices/></domain>' ;;
migrate) ;;
*) exit 2 ;;
esac`)
	e := migrationEngine(t)
	vmID := managedTestVM().ID
	destination, uri := "qemu+tls://192.0.2.20/system", "tcp://192.0.2.20"
	if err := e.MigrateVMLive(context.Background(), vmID, destination, uri, []byte("<domain><devices/></domain>"), "", []string{"vda", "vdb"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(capture, "args"))
	if err != nil {
		t.Fatal(err)
	}
	livePath := filepath.Join(e.stateDir, "migrate-"+vmID+"-live.xml")
	persistentPath := filepath.Join(e.stateDir, "migrate-"+vmID+".xml")
	want := []string{"--connect", "qemu:///system", "migrate", "--live", "--p2p", "--tls", "--persistent", "--undefinesource",
		"--copy-storage-inc", "--migrate-disks", "vda,vdb",
		"--xml", livePath, "--persistent-xml", persistentPath, vmID, destination, uri}
	if got := strings.Split(strings.TrimSpace(string(b)), "\n"); !slices.Equal(got, want) {
		t.Fatalf("migration arguments = %q, want %q", got, want)
	}
}

// A storage copy's disk bytes count toward the migration's progress; memory alone is unchanged.
func TestMigrationJobProgressIncludesCopiedDisks(t *testing.T) {
	vmID := managedTestVM().ID
	for _, tc := range []struct {
		name, stats string
		want        protocol.ClusterVMMigrationProgress
	}{
		{"memory only", "data_total: 100\ndata_processed: 40\ndata_remaining: 60\n",
			protocol.ClusterVMMigrationProgress{ProcessedBytes: 40, RemainingBytes: 60, TotalBytes: 100}},
		{"with disks", "data_total: 100\ndata_processed: 40\ndata_remaining: 60\nfile_total: 1000\nfile_processed: 250\nfile_remaining: 750\n",
			protocol.ClusterVMMigrationProgress{ProcessedBytes: 290, RemainingBytes: 810, TotalBytes: 1100}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeCommand(t, "virsh", "printf 'Job type: 1\\n"+strings.ReplaceAll(tc.stats, "\n", `\n`)+"'")
			got, err := MigrationJobProgress(context.Background(), vmID)
			if err != nil || got != tc.want {
				t.Fatalf("progress = %+v, %v; want %+v", got, err, tc.want)
			}
		})
	}
}

func TestManagedMigrationUSBTopology(t *testing.T) {
	// The running source has already had its USB address assigned by libvirt.
	// A destination with no address is rejected before QEMU transfers the guest.
	type usbController struct {
		Type  string `xml:"type,attr"`
		Model string `xml:"model,attr"`
		Index int    `xml:"index,attr"`
	}
	type usbTopology struct {
		Controllers []usbController `xml:"devices>controller"`
		Inputs      []struct {
			Type    string `xml:"type,attr"`
			Bus     string `xml:"bus,attr"`
			Address *struct {
				Type string `xml:"type,attr"`
				Bus  int    `xml:"bus,attr"`
				Port int    `xml:"port,attr"`
			} `xml:"address"`
		} `xml:"devices>input"`
	}
	var source usbTopology
	if err := xml.Unmarshal([]byte(`<domain><devices>
		<controller type="usb" index="0" model="qemu-xhci"/>
		<input type="tablet" bus="usb"><address type="usb" bus="0" port="1"/></input>
	</devices></domain>`), &source); err != nil {
		t.Fatal(err)
	}
	for _, machine := range []string{"q35", "pc-q35-9.2", "pc-i440fx-9.2"} {
		source.Controllers[0].Model = "qemu-xhci"
		if machine == "pc-i440fx-9.2" {
			source.Controllers[0].Model = "piix3-uhci"
		}
		for _, bus := range []string{"virtio", "scsi", "sata"} {
			t.Run(machine+"/"+bus, func(t *testing.T) {
				vm := managedTestVM()
				vm.Boot.Machine = machine
				vm.NICs = nil
				vm.Disks[0].Bus = bus
				targets, media, drivers := managedTargets(vm)
				domain, err := managedDomainXML(vm, nil, []string{"/shared/disk.qcow2"}, targets, media, "", drivers, "", "/shared/nvram.fd")
				if err != nil {
					t.Fatal(err)
				}
				live, err := withoutConsoleChannel(domain)
				if err != nil {
					t.Fatal(err)
				}
				for _, definition := range [][]byte{domain, live} {
					var target usbTopology
					if err := xml.Unmarshal(definition, &target); err != nil {
						t.Fatal(err)
					}
					if q35Machine(machine) {
						// These are the pre-fix guest's PCI controllers (root plus ports).
						// Changing their count also fails libvirt's migration ABI check.
						wantPCI := 9
						if bus == "sata" {
							wantPCI = 8
						}
						pci := 0
						for _, c := range target.Controllers {
							if c.Type == "pci" {
								pci++
							}
						}
						if pci != wantPCI {
							t.Fatalf("destination has %d PCI controllers, running source has %d", pci, wantPCI)
						}
					}
					target.Controllers = slices.DeleteFunc(target.Controllers, func(c usbController) bool { return c.Type != "usb" })
					if !reflect.DeepEqual(target, source) {
						t.Fatalf("destination USB topology differs from running source:\n%s", definition)
					}
				}
			})
		}
	}
}

func TestMigrationJobIdleRequiresAnUnambiguousNativeObservation(t *testing.T) {
	for _, tc := range []struct {
		name, output string
		fail, idle   bool
	}{
		{name: "idle", output: "Job type:         None\n", idle: true},
		{name: "idle whitespace", output: "\n Job type: None \n\n", idle: true},
		{name: "outgoing", output: "Job type: Unbounded\nOperation: Outgoing migration\n"},
		{name: "incoming unavailable", output: "migration statistics are available only on the source host", fail: true},
		{name: "connection failure", fail: true},
		{name: "empty"},
		{name: "missing job type", output: "Operation: Outgoing migration\n"},
		{name: "unknown job type", output: "Job type: Unknown\n"},
		{name: "malformed field", output: "Job type None\n"},
		{name: "duplicate fields", output: "Job type: None\nJob type: None\n"},
		{name: "contradictory fields", output: "Job type: None\nOperation: Outgoing migration\n"},
		{name: "error with idle text", output: "Job type: None\n", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MIGRATION_JOB_OUTPUT", tc.output)
			status := "0"
			if tc.fail {
				status = "1"
			}
			fakeCommand(t, "virsh", `test "$1" = --connect && test "$2" = qemu:///system && test "$3" = domjobinfo && test "$4" = `+managedTestVM().ID+` && test "$#" = 4 || exit 2
printf '%s' "$MIGRATION_JOB_OUTPUT"
exit `+status)
			if err := MigrationJobIdle(context.Background(), managedTestVM().ID); (err == nil) != tc.idle {
				t.Fatalf("native migration observation = %v, want idle %v", err, tc.idle)
			}
		})
	}
	if err := MigrationJobIdle(context.Background(), "not-a-vm"); err == nil {
		t.Fatal("invalid VM identity accepted")
	}
}

func TestMigrationRefusesRetainedOriginalsUntilExplicitRelease(t *testing.T) {
	for _, resource := range []string{"removed disk", "restore disk"} {
		t.Run(resource, func(t *testing.T) {
			l := newReleaseRetainedLab(t, "shut off")
			var retained, current string
			{
				retained, current = l.original, l.live
				if resource == "removed disk" {
					j, err := l.e.readJournal("create-1.json")
					if err != nil {
						t.Fatal(err)
					}
					detached := j.Command.VM.Disks[0]
					detached.Name, detached.BootOrder = "detached", 0
					j.Command.VM.Disks = append(j.Command.VM.Disks, detached)
					j.Disks = []string{l.live, l.original}
					j.DiskChains = [][]string{{l.live}, {l.original}}
					j.Targets = []string{"vda", "vdb"}
					if err := l.e.save(j); err != nil {
						t.Fatal(err)
					}
				}
			}
			before, err := os.ReadFile(filepath.Join(l.e.stateDir, "replace-1.json"))
			if err != nil {
				t.Fatal(err)
			}
			for _, attempt := range []func() error{
				func() error {
					_, err := l.e.MigrationLayout(context.Background(), l.vm.ID, false, "")
					return err
				},
				func() error { return l.e.ReleaseMigratedVM(context.Background(), "move-retained", l.vm.ID, false) },
			} {
				err := attempt()
				var blocked *MigrationLayoutBlockedError
				if !errors.As(err, &blocked) || blocked.VMID != l.vm.ID || !strings.Contains(err.Error(), "retained original") || !strings.Contains(err.Error(), "before retrying the move") {
					t.Fatalf("migration did not explain retained-resource refusal: %v", err)
				}
			}
			after, err := os.ReadFile(filepath.Join(l.e.stateDir, "replace-1.json"))
			if err != nil || string(after) != string(before) || !fileExists(retained) || !fileExists(current) {
				t.Fatalf("refused migration changed source ownership or files: %v", err)
			}
			if fileExists(migrationArchiveDir(l.e.stateDir, "move-retained")) {
				t.Fatal("refused migration archived source ownership")
			}
			js := mustManagedJournals(t, l.e)
			cur, err := managedCurrent(js, l.vm.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(managedDeleteDiskPaths(js, cur), retained) || !slices.ContainsFunc(storageDependencies(js, "s"), func(d string) bool { return strings.Contains(d, "retained disk") }) {
				t.Fatal("refused migration lost retained disk delete/dependency discovery")
			}
			if result := l.release(t, "release-before-move", l.vm.Name); result.Status != "succeeded" {
				t.Fatalf("release before migration: %+v", result)
			}
			if fileExists(retained) || !fileExists(current) {
				t.Fatal("release did not remove only retained originals")
			}
			receipt, err := l.e.readJournal("release-before-move.json")
			if err != nil {
				t.Fatal(err)
			}
			receipt.Result.Status, receipt.Result.Error = "failed", "release receipt not confirmed"
			if err := l.e.save(receipt); err != nil {
				t.Fatal(err)
			}
			if _, err := l.e.MigrationLayout(context.Background(), l.vm.ID, false, ""); err == nil {
				t.Fatal("missing originals without a confirmed release allowed migration")
			}
			receipt.Result.Status, receipt.Result.Error = "succeeded", ""
			if err := l.e.save(receipt); err != nil {
				t.Fatal(err)
			}
			layout, err := l.e.MigrationLayout(context.Background(), l.vm.ID, false, "")
			if err != nil {
				t.Fatalf("migration remained blocked after confirmed release: %v", err)
			}
			target := migrationEngine(t)
			stubManagedDiskChains(target)
			next := layout.Spec
			next.HostID, next.Revision = "host-b", next.Revision+1
			if _, err := target.AdoptMigratedVM(context.Background(), "move-retained", next, layout, []byte("<domain/>"), nil); err != nil {
				t.Fatal(err)
			}
			storage, err := l.e.readJournal("storage-1.json")
			if err != nil {
				t.Fatal(err)
			}
			storage.Command.Storage.HostID, storage.AppliedStorage.HostID = next.HostID, next.HostID
			if err := target.save(storage); err != nil {
				t.Fatal(err)
			}
			migrationVirsh(t)
			if err := l.e.ReleaseMigratedVM(context.Background(), "move-retained", l.vm.ID, false); err != nil {
				t.Fatalf("released migration could not archive source: %v", err)
			}
			if _, err := l.e.VMDefinition(l.vm.ID); err == nil {
				t.Fatal("source still owns the migrated VM")
			}
			targetJS := mustManagedJournals(t, target)
			targetCur, err := managedCurrent(targetJS, l.vm.ID)
			if err != nil || !slices.Equal(managedDeleteDiskPaths(targetJS, targetCur), []string{l.live}) {
				t.Fatalf("target current disk ownership after released migration: %+v, %v", targetCur, err)
			}
			fakeCommand(t, "virsh", `case "$3" in domstate) echo "shut off";; list) ;; snapshot-list) ;; checkpoint-list) printf '\n';; undefine) exit 0;; *) exit 2;; esac`)
			targetLab := releaseRetainedLab{e: target, vm: next, live: l.live, original: retained}
			if result := targetLab.release(t, "release-after-move", next.Name); result.Status != "succeeded" || !fileExists(l.live) {
				t.Fatalf("target release after the completed source release removed something: %+v", result)
			}
			if result := targetLab.delete(t, "delete-after-move", true); result.Status != "succeeded" {
				t.Fatalf("target wipe delete after released migration: %+v", result)
			}
			if fileExists(l.live) || len(storageDependencies(mustManagedJournals(t, target), "s")) != 0 {
				t.Fatal("target wipe left disks or stale storage dependencies")
			}
		})
	}
}

// The layer a pivoted orphan snapshot delete left on storage arrives with the VM as a retained
// file: storage detach still sees it, the VM cannot move on until it is released, a delete that
// keeps the disks keeps it, and a delete that wipes them removes it.
func TestMovedVMKeepsTheLayerAPivotedSnapshotDeleteLeft(t *testing.T) {
	for _, wipe := range []bool{false, true} {
		t.Run(map[bool]string{false: "delete keeping disks", true: "delete wiping disks"}[wipe], func(t *testing.T) {
			l := newReleaseRetainedLab(t, "shut off")
			layout := MigrationLayout{Spec: l.vm, Disks: []string{l.live}, DiskChains: [][]string{{l.live}}, Targets: []string{"vda"}, Retained: []MigrationRetained{{Path: l.original, StorageID: l.vm.Disks[0].StorageID}}}
			target := migrationEngine(t)
			stubManagedDiskChains(target)
			next := l.vm
			next.HostID, next.Revision = "host-b", next.Revision+1
			if _, err := target.AdoptMigratedVM(context.Background(), "move-pivoted", next, layout, []byte("<domain/>"), nil); err != nil {
				t.Fatal(err)
			}
			storage, err := l.e.readJournal("storage-1.json")
			if err != nil {
				t.Fatal(err)
			}
			storage.Command.Storage.HostID, storage.AppliedStorage.HostID = next.HostID, next.HostID
			if err := target.save(storage); err != nil {
				t.Fatal(err)
			}
			js := mustManagedJournals(t, target)
			cur, err := managedCurrent(js, l.vm.ID)
			if err != nil || !slices.Contains(managedDeleteDiskPaths(js, cur), l.original) ||
				!slices.ContainsFunc(storageDependencies(js, "s"), func(d string) bool { return strings.Contains(d, "retained disk") }) {
				t.Fatalf("the retained layer is not listed with the VM's files: %v", err)
			}
			var blocked *MigrationLayoutBlockedError
			if _, err := target.MigrationLayout(context.Background(), l.vm.ID, false, ""); !errors.As(err, &blocked) {
				t.Fatalf("a VM holding a retained layer was exported: %v", err)
			}
			fakeCommand(t, "virsh", `case "$3" in domstate) echo "shut off";; list) ;; snapshot-list) ;; checkpoint-list) printf '\n';; undefine) exit 0;; *) exit 2;; esac`)
			targetLab := releaseRetainedLab{e: target, vm: next, live: l.live, original: l.original}
			if result := targetLab.delete(t, "delete-pivoted", wipe); result.Status != "succeeded" {
				t.Fatalf("delete: %+v", result)
			}
			if kept := fileExists(l.original); kept == wipe || fileExists(l.live) == wipe {
				t.Fatalf("delete wiping=%v left the retained layer %v and the disk %v", wipe, kept, fileExists(l.live))
			}
		})
	}
}

func TestMigrationReleaseReceiptsDoNotCoverReusedDiskPaths(t *testing.T) {
	for _, backend := range []string{"file", "shared-lvm", "restore-replace"} {
		t.Run(backend, func(t *testing.T) {
			e := migrationEngine(t)
			vm := managedTestVM()
			root := t.TempDir()
			retained, live := filepath.Join(root, "disk-0.qcow2"), filepath.Join(root, "disk-1.qcow2")
			if backend == "shared-lvm" {
				retained, live = "/dev/nex-vg/nex-vm-disk-0", "/dev/nex-vg/nex-vm-disk-1"
			}
			old := vm
			old.Revision = 1
			saveMigrationJournal(t, e, managedJournal{Command: protocol.Command{OperationID: "retain-first", Kind: "vm-update", VM: &old},
				Disks: []string{live}, DiskChains: [][]string{{live}}, Targets: []string{"vda"}, Retained: []string{retained}})
			receipt := managedJournal{Command: protocol.Command{OperationID: "release-first", Kind: "vm-release-retained",
				ReleaseRetained: &protocol.VMReleaseRetainedRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Confirmation: vm.Name}},
				Retained: []string{retained}, RetainedReleaseProducers: []string{"retain-first"}}
			saveMigrationJournal(t, e, receipt)
			if _, err := e.MigrationLayout(context.Background(), vm.ID, false, ""); err != nil {
				t.Fatalf("first producer's release not recognized: %v", err)
			}
			reuse := vm
			reuse.Revision = 2
			reuse.Disks = append(slices.Clone(vm.Disks), protocol.VMDisk{StorageID: "s", Name: "reused", SizeGiB: 1, Bus: "virtio"})
			saveMigrationJournal(t, e, managedJournal{Command: protocol.Command{OperationID: "reuse-path", Kind: "vm-update", VM: &reuse},
				Disks: []string{live, retained}, DiskChains: [][]string{{live}, {retained}}, Targets: []string{"vda", "vdb"}})
			if _, err := e.MigrationLayout(context.Background(), vm.ID, false, ""); err != nil {
				t.Fatalf("current reused disk was mistaken for a detached original: %v", err)
			}
			next := vm
			next.Revision = 3
			producer := managedJournal{Command: protocol.Command{OperationID: "retain-second", Kind: "vm-update", VM: &next},
				Disks: []string{live}, DiskChains: [][]string{{live}}, Targets: []string{"vda"}, Retained: []string{retained}}
			if backend == "restore-replace" {
				producer.BackupRestore = true
			}
			saveMigrationJournal(t, e, producer)
			for range 2 {
				var blocked *MigrationLayoutBlockedError
				_, err := e.MigrationLayout(context.Background(), vm.ID, false, "")
				if !errors.As(err, &blocked) {
					t.Fatalf("old release covered a reused disk's new retaining event: %v", err)
				}
				// Redelivery of the old receipt must not widen it to later producers.
				saveMigrationJournal(t, e, receipt)
			}
			receipt.Command.OperationID = "release-second"
			receipt.RetainedReleaseProducers = []string{"retain-first", "retain-second"}
			saveMigrationJournal(t, e, receipt)
			if _, err := e.MigrationLayout(context.Background(), vm.ID, false, ""); err != nil {
				t.Fatalf("new producer's confirmed release did not permit migration: %v", err)
			}
			migrationVirsh(t)
			if err := e.ReleaseMigratedVM(context.Background(), "move-reused", vm.ID, false); err != nil {
				t.Fatalf("released reused resource could not be archived: %v", err)
			}
		})
	}
}

func TestMigrationCarriesSnapshotBranchHeadsWithoutTreatingThemAsOriginals(t *testing.T) {
	m := newMovingSnapshotVM(t)
	root := t.TempDir()
	d, f := filepath.Join(root, "head-d.qcow2"), filepath.Join(root, "head-f.qcow2")
	for _, path := range []string{d, f} {
		if err := os.WriteFile(path, []byte("snapshot layer"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	setHead := func(j *managedJournal, path string) {
		t.Helper()
		old := j.Disks[0]
		record := *j.SnapshotRevert
		record.ObservedAfter = cloneSnapshotObservation(record.ObservedAfter)
		record.ObservedAfter.Disks[0].Source = path
		record.ObservedAfter.Disks[0].Layers[0] = path
		record.ObservedDomain = []byte(strings.ReplaceAll(string(record.ObservedDomain), old, path))
		var err error
		record.ObservedAfter.DefinitionSHA256, err = snapshotDefinitionDigest(record.ObservedDomain)
		if err != nil {
			t.Fatal(err)
		}
		j.SnapshotRevert = &record
		j.Disks, j.DiskChains = snapshotObservationProjection(*record.ObservedAfter)
		j.Domain = record.ObservedDomain
		projection := *j.CurrentProjection
		projection.Disks, projection.DiskChains, projection.Domain = j.Disks, j.DiskChains, j.Domain
		j.CurrentProjection = &projection
	}
	setHead(&m.revert, d)
	markSnapshotSettled(&m.revert)
	if err := m.source.saveSnapshotJournal(m.revert); err != nil {
		t.Fatal(err)
	}
	// B captures the first revert's D. A later revert to A leaves the current guest on F.
	m.childXML = labPoint("snapshot-child", "snapshot-target", m.revert.Domain)
	m.sourceLab.write(t, "points/nex-snapshot-child", m.childXML)
	later := m.revert
	later.Command.OperationID, later.Result.OperationID = "snapshot-revert-again", "snapshot-revert-again"
	before := m.revert.SnapshotRevert.ResultSpec
	later.Command.VM = &before
	record := *later.SnapshotRevert
	record.BeforeDomain = slices.Clone(m.revert.SnapshotRevert.ObservedDomain)
	record.Before = *cloneSnapshotObservation(m.revert.SnapshotRevert.ObservedAfter)
	var err error
	record.ResultSpec, err = protocol.ClusterVMSnapshotRevertSpec(record.CapturedSpec, before)
	if err != nil {
		t.Fatal(err)
	}
	later.SnapshotRevert = &record
	projection := *later.CurrentProjection
	projection.Spec = record.ResultSpec
	later.CurrentProjection = &projection
	setHead(&later, f)
	reservation := *later.RecoveryReservation
	reservation.OperationID, reservation.OwnerOperationOrder = later.Command.OperationID, reservation.OwnerOperationOrder+1
	reservation.SpecRevision = before.Revision
	hash := func(value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return sha256Hex(raw)
	}
	reservation.SpecSHA256, reservation.DiskIdentitySHA256 = hash(before), hash(before.Disks)
	reservation.ResultSpecSHA256 = hash(later.SnapshotRevert.ResultSpec)
	reservation.IntentSHA256, err = managedSnapshotRevertIntentDigest(later.Command, *later.SnapshotRevert)
	if err != nil {
		t.Fatal(err)
	}
	later.RecoveryReservation = &reservation
	if err := m.source.saveSnapshotJournal(later); err != nil {
		t.Fatal(err)
	}
	layout, err := m.source.MigrationLayout(context.Background(), before.ID, false, "")
	if err != nil || layout.Disks[0] != f {
		t.Fatalf("snapshot branch head was mistaken for a retained original: %+v, %v", layout, err)
	}
	history, items, err := m.source.SnapshotHistory(context.Background(), before.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, point := range history.Points {
		if point.ID == "snapshot-child" && !strings.Contains(string(items[point.SHA256]), d) {
			t.Fatal("exported branch history lost its captured D head")
		}
	}
	target, lab := newSnapshotTarget(t, before.ID, "shut off")
	if err := target.StageSnapshotHistory("move-branch", items); err != nil {
		t.Fatal(err)
	}
	next := layout.Spec
	next.HostID, next.Revision = "host-b", next.Revision+1
	if _, err := target.AdoptMigratedVM(context.Background(), "move-branch", next, layout, later.Domain, &history); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lab.read(t, "points/nex-snapshot-child"), d) {
		t.Fatal("target snapshot branch lost the transferred D dependency")
	}
	for _, status := range []string{"succeeded", "needs_attention"} {
		gate := migrationEngine(t)
		for _, j := range mustManagedJournals(t, target) {
			if err := gate.save(j); err != nil {
				t.Fatal(err)
			}
		}
		extra := next
		extra.Revision++
		retained := filepath.Join(root, "true-original.qcow2")
		if status == "needs_attention" {
			retained = f // An interrupted replace may still run on its pre-cutover disk.
		}
		saveMigrationJournal(t, gate, managedJournal{Command: protocol.Command{OperationID: "restore-retained-" + status, Kind: "vm-update", VM: &extra},
			Result: protocol.Result{OperationID: "restore-retained-" + status, Status: status}, Disks: []string{f}, DiskChains: layout.DiskChains,
			Targets: layout.Targets, Retained: []string{retained}, BackupRestore: true})
		if _, err := gate.MigrationLayout(context.Background(), before.ID, false, ""); err == nil {
			t.Fatalf("%s restore originals did not block migration alongside snapshot branches", status)
		}
		var blocked *MigrationLayoutBlockedError
		if err := gate.ReleaseMigratedVM(context.Background(), "move-originals", before.ID, false); !errors.As(err, &blocked) {
			t.Fatalf("%s restore originals did not block source archival: %v", status, err)
		}
	}
}

// A UEFI VM on a shared filesystem that never started has no variable store yet: its layout names
// none, so a recovery record does not point at a missing file. After the first start the store exists
// and is named again. A store on shared LVM or one the host keeps is reported as libvirt names it.
func TestMigrationLayoutNamesAVariableStoreOnlyOnceItExists(t *testing.T) {
	ctx := context.Background()
	e := migrationEngine(t)
	vm := managedTestVM()
	vm.Boot.Firmware = "uefi"
	dir := filepath.Join(t.TempDir(), "nex/vms", vm.Folder)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	disk, nvram := filepath.Join(dir, "disk-0.qcow2"), filepath.Join(dir, "nvram.fd")
	targets, media, drivers := managedTargets(vm)
	saveMigrationJournal(t, e, managedJournal{Command: protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &vm}, Stage: "defined",
		Disks: []string{disk}, Targets: targets, MediaTarget: media, DriversTarget: drivers})
	fakeCommand(t, "virsh", `shift 2
case "$1" in
dumpxml) echo '<domain type="kvm"><os><nvram>`+nvram+`</nvram></os></domain>' ;;
*) exit 2 ;;
esac`)
	layout, err := e.MigrationLayout(ctx, vm.ID, true, "")
	if err != nil || layout.NVRAM != "" || layout.TPM != "" {
		t.Fatalf("layout of a VM that never started = %+v, %v", layout, err)
	}
	if err := os.WriteFile(nvram, []byte("vars"), 0600); err != nil {
		t.Fatal(err)
	}
	if layout, err = e.MigrationLayout(ctx, vm.ID, true, ""); err != nil || layout.NVRAM != nvram {
		t.Fatalf("layout after the first start = %+v, %v", layout, err)
	}
	// A store that is not in a VM directory on a shared filesystem is reported as libvirt names it.
	host := "/var/lib/libvirt/qemu/nvram/" + vm.ID + "_VARS.fd"
	fakeCommand(t, "virsh", `shift 2
case "$1" in
dumpxml) echo '<domain type="kvm"><os><nvram>`+host+`</nvram></os></domain>' ;;
*) exit 2 ;;
esac`)
	if layout, err = e.MigrationLayout(ctx, vm.ID, true, ""); err != nil || layout.NVRAM != host {
		t.Fatalf("layout with a host-local store = %+v, %v", layout, err)
	}
}

func TestLiveMigrationAdoptionSettlesWithoutRenewingPrivateAdmission(t *testing.T) {
	target := migrationEngine(t)
	spec := managedTestVM()
	spec.Revision++
	spec.HostID = "host-b"
	network := protocol.NetworkRegistration{ID: spec.NICs[0].NetworkID, ClusterID: spec.ClusterID, HostID: spec.HostID, Kind: "private", Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: spec.HostID, Interface: "eth0", Address: "192.0.2.1"}}}}
	network.Source, _ = PrivateNetworkDevices(network.ID)
	saveMigrationJournal(t, target, managedJournal{Command: protocol.Command{OperationID: "private-network", Kind: "network-register", Network: &network}})
	layout := MigrationLayout{Spec: spec}
	domain := []byte("<domain/>")
	if _, err := target.AdoptMigratedVM(context.Background(), "private-live-adopt", spec, layout, domain, nil); err != nil {
		t.Fatalf("recording a live arrival rechecked private admission after cutover: %v", err)
	}
	got, err := target.VMDefinition(spec.ID)
	if err != nil || got.HostID != spec.HostID {
		t.Fatalf("live arrival was not durably adopted: %+v, %v", got, err)
	}
}

func TestLiveMigrationAdoptionSettlesWithoutRenewingTimingAdmission(t *testing.T) {
	target := migrationEngine(t)
	spec := managedTestVM()
	spec.Revision++
	spec.GuestOS, spec.HostID = "windows", "host-b"
	domain := []byte(`<domain type="kvm"><uuid>` + spec.ID + `</uuid><features><hyperv mode="custom"><relaxed state="on"/><vapic state="on"/><spinlocks state="on" retries="8191"/></hyperv></features><clock offset="localtime"/></domain>`)
	timing, err := MigrationDomainTiming(spec, domain)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	layout := MigrationLayout{Spec: spec, GuestTiming: timing}
	if _, err := target.AdoptMigratedVM(context.Background(), "timing-live-adopt", spec, layout, domain, nil); err != nil {
		t.Fatalf("recording an existing live guest depended on a new capability query: %v", err)
	}
	if _, err := target.VMDefinition(spec.ID); err != nil {
		t.Fatal(err)
	}
}

func TestMigrationJobIdleObservesEndedNativeJobs(t *testing.T) {
	for _, tc := range []struct {
		name, job, failure, listed, state string
		listFails, stateFails, idle       bool
	}{
		{name: "numeric no job", job: "Job type: 0\n", idle: true},
		{name: "numeric active job", job: "Job type: 2\n"},
		{name: "numeric contradictory job", job: "Job type: 0\nOperation: Outgoing migration\n"},
		{name: "shut off", failure: "Requested operation is not valid: domain is not running", listed: managedTestVM().ID, state: "shut off", idle: true},
		{name: "absent", failure: "failed to get domain", stateFails: true, idle: true},
		{name: "absence race", failure: "failed to get domain", state: "running"},
		{name: "absence race to inactive incoming domain", failure: "failed to get domain", state: "shut off"},
		{name: "defined lookup failure", failure: "failed to get domain", listed: managedTestVM().ID, stateFails: true},
		{name: "listing failure", failure: "failed to get domain", listFails: true, stateFails: true},
		{name: "state failure", failure: "Requested operation is not valid: domain is not running", listed: managedTestVM().ID, stateFails: true},
		{name: "incoming while shut off", failure: "migration statistics are available only on the source host", listed: managedTestVM().ID, state: "shut off"},
		{name: "incoming while absent", failure: "migration statistics are available only on the source host", stateFails: true},
		{name: "connection failure while shut off", failure: "Cannot recv data: connection reset by peer", listed: managedTestVM().ID, state: "shut off"},
		{name: "active despite absent listing", job: "Job type: Unbounded\nOperation: Outgoing migration\n", stateFails: true},
		{name: "malformed despite shut off", job: "unrecognized native output\n", listed: managedTestVM().ID, state: "shut off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MIGRATION_JOB_OUTPUT", tc.job)
			t.Setenv("MIGRATION_JOB_FAILURE", tc.failure)
			t.Setenv("MIGRATION_LISTED", tc.listed)
			t.Setenv("MIGRATION_STATE", tc.state)
			listStatus, stateStatus := "0", "0"
			if tc.listFails {
				listStatus = "1"
			}
			if tc.stateFails {
				stateStatus = "1"
			}
			fakeCommand(t, "virsh", `test "$1" = --connect && test "$2" = qemu:///system || exit 2
case "$3" in
domjobinfo)
  test "$4" = `+managedTestVM().ID+` || exit 2
  if [ -n "$MIGRATION_JOB_FAILURE" ]; then printf 'error: %s\n' "$MIGRATION_JOB_FAILURE" >&2; exit 1; fi
  printf '%s' "$MIGRATION_JOB_OUTPUT" ;;
list)
  test "$4" = --all && test "$5" = --uuid || exit 2
  printf '%s\n' "$MIGRATION_LISTED"
  exit `+listStatus+` ;;
domstate)
  test "$4" = `+managedTestVM().ID+` || exit 2
  if [ `+stateStatus+` = 1 ]; then echo 'error: failed to get domain' >&2; exit 1; fi
  printf '%s\n' "$MIGRATION_STATE" ;;
*) exit 2 ;;
esac`)
			err := MigrationJobIdle(context.Background(), managedTestVM().ID)
			if (err == nil) != tc.idle {
				t.Fatalf("native migration observation = %v, want idle %v", err, tc.idle)
			}
			if !tc.idle && tc.failure != "" && !strings.Contains(err.Error(), tc.failure) {
				t.Fatalf("native diagnostic was lost: %v, want %q", err, tc.failure)
			}
		})
	}
}

func TestInventoryLayoutSkipsPreReservationSnapshotAndAbortPreReservationSnapshot(t *testing.T) {
	ctx := context.Background()
	e := migrationEngine(t)
	vm := managedTestVM()
	disk := filepath.Join(t.TempDir(), "disk-0.qcow2")
	targets, media, drivers := managedTargets(vm)
	saveMigrationJournal(t, e, managedJournal{
		Command: protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &vm}, Stage: "defined",
		Disks: []string{disk}, Targets: targets, MediaTarget: media, DriversTarget: drivers,
	})
	fakeCommand(t, "virsh", `shift 2
case "$1" in
dumpxml) echo '<domain type="kvm"><uuid>`+vm.ID+`</uuid></domain>' ;;
domstate) echo 'shut off' ;;
snapshot-list) exit 0 ;;
*) exit 2 ;;
esac`)
	snapCmd, snapRec, reserved := managedRecoveryEntryForTest(vm, "bsn-stuck123")
	saveMigrationJournal(t, e, managedJournal{
		Command:       snapCmd,
		Result:        protocol.Result{OperationID: snapCmd.OperationID, Status: "needs_attention", Error: "unconfirmed"},
		Stage:         "snapshot-local-intent",
		RecoveryStage: "local-intent",
		Snapshot:      &snapRec,
	})
	// Strict MigrationLayout still refuses while local-intent is present,
	// whereas InventoryLayout skips pre-reservation journals so inventory can report the layout.
	if _, err := e.MigrationLayout(ctx, vm.ID, false, ""); err == nil || !strings.Contains(err.Error(), "unresolved operation") {
		t.Fatalf("MigrationLayout with local-intent = %v, want unresolved operation refusal", err)
	}
	if layout, err := e.InventoryLayout(ctx, vm.ID); err != nil || layout.Spec.ID != vm.ID || len(layout.Disks) != 1 || layout.Disks[0] != disk {
		t.Fatalf("InventoryLayout with local-intent = %+v, %v", layout, err)
	}
	pre, ok, err := e.PreReservationSnapshot(vm.ID)
	if err != nil || !ok || pre.OperationID != snapCmd.OperationID || pre.Kind != "snapshot-create" || pre.Stage != "local-intent" ||
		pre.IntentSHA256 != reserved.IntentSHA256 || len(pre.JournalSHA256) != 64 {
		t.Fatalf("PreReservationSnapshot = %+v, ok=%t, err=%v", pre, ok, err)
	}
	// Once a reservation is persisted, both InventoryLayout and PreReservationSnapshot treat it as reserved.
	saveMigrationJournal(t, e, managedJournal{
		Command:             snapCmd,
		Result:              protocol.Result{OperationID: snapCmd.OperationID, Status: "needs_attention"},
		Stage:               "snapshot-reserved",
		RecoveryStage:       "reserved",
		RecoveryReservation: &reserved,
		Snapshot:            &snapRec,
	})
	if _, err := e.InventoryLayout(ctx, vm.ID); err == nil {
		t.Fatal("InventoryLayout succeeded despite a reserved snapshot journal")
	}
	if _, ok, err := e.PreReservationSnapshot(vm.ID); err != nil || ok {
		t.Fatalf("PreReservationSnapshot on reserved journal = ok=%t err=%v, want false", ok, err)
	}
	confirm := func(PreReservationSnapshotInfo) error { return nil }
	if err := e.AbortPreReservationSnapshot(ctx, vm.ID, snapCmd.OperationID, confirm); err == nil {
		t.Fatal("AbortPreReservationSnapshot removed a reserved snapshot journal")
	}
	// Back to local-intent: AbortPreReservationSnapshot verifies zero native effects and removes it.
	saveMigrationJournal(t, e, managedJournal{
		Command:       snapCmd,
		Result:        protocol.Result{OperationID: snapCmd.OperationID, Status: "needs_attention"},
		Stage:         "snapshot-local-intent",
		RecoveryStage: "local-intent",
		Snapshot:      &snapRec,
	})
	if err := e.AbortPreReservationSnapshot(ctx, vm.ID, snapCmd.OperationID, confirm); err != nil {
		t.Fatalf("AbortPreReservationSnapshot = %v", err)
	}
	if _, ok, err := e.PreReservationSnapshot(vm.ID); err != nil || ok {
		t.Fatalf("PreReservationSnapshot after abort = ok=%t err=%v, want false", ok, err)
	}
}
