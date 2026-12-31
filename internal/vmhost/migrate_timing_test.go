// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func migrationTimingProfiles() map[string]*GuestTiming {
	var current managedDomain
	applyGuestOSDefaults(&current, "windows")
	return map[string]*GuestTiming{
		"absent":    {},
		"legacy":    {HyperV: &hypervXML{Mode: "custom", Relaxed: hypervStateXML{State: "on"}, VAPIC: hypervStateXML{State: "on"}, Spinlocks: hypervSpinlocksXML{State: "on", Retries: 8191}}, Clock: &clockXML{Offset: "localtime"}},
		"synthetic": guestTimingFromDomain(current),
	}
}

func migrationTimingLayout(t *testing.T, timing *GuestTiming) (*ManagedEngine, MigrationLayout, []byte) {
	t.Helper()
	vm := managedTestVM()
	vm.GuestOS, vm.Boot.Firmware, vm.NICs, vm.MediaID = "windows", "bios", nil, ""
	disk := filepath.Join(t.TempDir(), "disk.qcow2")
	lab := newSimLabHost(t, vm.ID)
	lab.addImage(disk, "", nil)
	targets, media, drivers := managedTargets(vm)
	layout := MigrationLayout{Spec: vm, GuestTiming: timing, Disks: []string{disk}, DiskChains: [][]string{{disk}}, Targets: targets, MediaTarget: media, DriversTarget: drivers}
	raw, err := managedDomainXML(vm, nil, layout.Disks, targets, media, "", drivers, "", "")
	if err == nil && timing != nil {
		raw, err = applyGuestTiming(raw, timing)
	}
	if err != nil {
		t.Fatal(err)
	}
	return migrationEngine(t), layout, raw
}

const migrationTimingCaps = `<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><features><hyperv supported="yes"><enum name="features"><value>relaxed</value><value>vapic</value><value>spinlocks</value><value>vpindex</value><value>synic</value><value>stimer</value><value>time</value></enum></hyperv></features></domainCapabilities>`

func TestMigrationExportsObservedWindowsTiming(t *testing.T) {
	for name, timing := range migrationTimingProfiles() {
		for _, observe := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "/journal", true: "/native"}[observe], func(t *testing.T) {
				e, layout, raw := migrationTimingLayout(t, timing)
				journalRaw := raw
				if observe {
					// An explicit export observes native policy, not stale journal policy.
					var err error
					journalRaw, err = applyGuestTiming(raw, &GuestTiming{})
					if err != nil {
						t.Fatal(err)
					}
				}
				saveMigrationJournal(t, e, managedJournal{Command: protocol.Command{OperationID: "create-timing", Kind: "vm-create", VM: &layout.Spec}, Domain: journalRaw, Disks: layout.Disks, DiskChains: layout.DiskChains, Targets: layout.Targets, MediaTarget: layout.MediaTarget, DriversTarget: layout.DriversTarget})
				fakeCommand(t, "virsh", `shift 2
case "$1" in
dumpxml) cat <<'DOMAIN'
`+string(raw)+`
DOMAIN
;;
domstate) echo running ;;
*) exit 2 ;;
esac`)
				got, err := e.MigrationLayout(context.Background(), layout.Spec.ID, observe, "")
				if err != nil || !reflect.DeepEqual(got.GuestTiming, timing) {
					t.Fatalf("observed timing = %#v, %v; want %#v", got.GuestTiming, err, timing)
				}
			})
		}
	}
}

func TestMigrationRefusesDivergentLiveWindowsTiming(t *testing.T) {
	e, layout, raw := migrationTimingLayout(t, migrationTimingProfiles()["legacy"])
	saveMigrationJournal(t, e, managedJournal{Command: protocol.Command{OperationID: "create-timing", Kind: "vm-create", VM: &layout.Spec}, Domain: raw, Disks: layout.Disks, Targets: layout.Targets, MediaTarget: layout.MediaTarget, DriversTarget: layout.DriversTarget})
	live, err := applyGuestTiming(raw, migrationTimingProfiles()["synthetic"])
	if err != nil {
		t.Fatal(err)
	}
	fakeCommand(t, "virsh", `shift 2
case "$1" in
dumpxml)
  case "$*" in
  *--inactive*) cat <<'PERSISTENT'
`+string(raw)+`
PERSISTENT
;;
  *) cat <<'LIVE'
`+string(live)+`
LIVE
;;
  esac ;;
domstate) echo running ;;
*) exit 2 ;;
esac`)
	if _, err := e.MigrationLayout(context.Background(), layout.Spec.ID, true, ""); err == nil || !strings.Contains(err.Error(), "clock settings differ from its saved settings") {
		t.Fatalf("divergent live timing accepted: %v", err)
	}
}

func TestMigrationPreservesWindowsTimingOnBothArrivalPaths(t *testing.T) {
	for name, timing := range migrationTimingProfiles() {
		for _, live := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "/stopped", true: "/live"}[live], func(t *testing.T) {
				e, layout, _ := migrationTimingLayout(t, timing)
				dir := t.TempDir()
				t.Setenv("TIMING_MIGRATION_DIR", dir)
				fakeCommand(t, "virsh", `shift 2
case "$1" in
domcapabilities) echo '`+migrationTimingCaps+`' ;;
define) cp "$2" "$TIMING_MIGRATION_DIR/defined.xml" ;;
autostart|snapshot-list) ;;
dominfo) echo 'Autostart: disable' ;;
dumpxml) echo '<domain/>' ;;
migrate)
  while [ "$#" -gt 0 ]; do
    case "$1" in
    --xml) cp "$2" "$TIMING_MIGRATION_DIR/live.xml"; shift ;;
    --persistent-xml) cp "$2" "$TIMING_MIGRATION_DIR/persistent.xml"; shift ;;
    esac
    shift
  done ;;
*) exit 2 ;;
esac`)
				ctx := context.Background()
				var domain []byte
				var err error
				if live {
					domain, err = e.MigrationDomainXML(ctx, layout.Spec, layout)
					if err == nil {
						err = e.MigrateVMLive(ctx, layout.Spec.ID, "qemu+tls://target.example.test/system", "tcp://target.example.test", domain, "", nil)
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				got, err := e.AdoptMigratedVM(ctx, "move-timing", layout.Spec, layout, domain, nil)
				if err != nil {
					t.Fatal(err)
				}
				definitions := [][]byte{got}
				if live {
					for _, file := range []string{"live.xml", "persistent.xml"} {
						raw, err := os.ReadFile(filepath.Join(dir, file))
						if err != nil {
							t.Fatal(err)
						}
						definitions = append(definitions, raw)
					}
				}
				for _, raw := range definitions {
					var observed managedDomain
					if xml.Unmarshal(raw, &observed) != nil || !reflect.DeepEqual(guestTimingFromDomain(observed), timing) {
						t.Fatalf("arrival changed %s timing: %s", name, raw)
					}
				}
			})
		}
	}
}

func TestMigrationWindowsTimingRefusedBeforeTargetEffects(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(map[bool]string{false: "unsupported", true: "unknown"}[missing], func(t *testing.T) {
			e, layout, _ := migrationTimingLayout(t, migrationTimingProfiles()["synthetic"])
			if missing {
				layout.GuestTiming = nil
			}
			log := filepath.Join(t.TempDir(), "native-calls")
			t.Setenv("TIMING_MIGRATION_LOG", log)
			fakeCommand(t, "virsh", `shift 2
echo "$*" >> "$TIMING_MIGRATION_LOG"
case "$1" in
domcapabilities) echo '<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><features><hyperv supported="no"/></features></domainCapabilities>' ;;
*) exit 2 ;;
esac`)
			for _, live := range []bool{false, true} {
				var err error
				if live {
					_, err = e.MigrationDomainXML(context.Background(), layout.Spec, layout)
				} else {
					_, err = e.AdoptMigratedVM(context.Background(), "refused-timing", layout.Spec, layout, nil, nil)
				}
				want := "Windows Hyper-V feature"
				if missing {
					want = "no observed guest timing profile"
				}
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("refusal = %v, want %s", err, want)
				}
			}
			if _, ok := e.JournaledCommand(MigrationJournalID("refused-timing")); ok {
				t.Fatal("refusal admitted a target journal")
			}
			calls, err := os.ReadFile(log)
			if missing && !os.IsNotExist(err) {
				t.Fatalf("unknown profile ran native commands: %s, %v", calls, err)
			}
			if !missing && (err != nil || strings.Count(string(calls), "domcapabilities --virttype kvm --arch x86_64 --machine q35") != 2) {
				t.Fatalf("capability checks = %s, %v", calls, err)
			}
		})
	}
}

func TestMigrationAdmittedWindowsDomainIsNotRegenerated(t *testing.T) {
	for _, status := range []string{"pending", "succeeded"} {
		t.Run(status, func(t *testing.T) {
			e, layout, raw := migrationTimingLayout(t, migrationTimingProfiles()["legacy"])
			id := MigrationJournalID("admitted-timing")
			layout.Spec.Revision = 1
			saveMigrationJournal(t, e, managedJournal{Command: protocol.Command{OperationID: id, Kind: "vm-update", VM: &layout.Spec}, Result: protocol.Result{OperationID: id, Status: status}, Domain: raw, Disks: layout.Disks, Targets: layout.Targets, MediaTarget: layout.MediaTarget, DriversTarget: layout.DriversTarget})
			layout.GuestTiming = nil // Older admitted requests did not carry a profile.
			fakeCommand(t, "virsh", `shift 2
case "$1" in
define|autostart) ;;
dominfo) echo 'Autostart: disable' ;;
*) exit 2 ;;
esac`)
			got, err := e.AdoptMigratedVM(context.Background(), "admitted-timing", layout.Spec, layout, nil, nil)
			if err != nil || string(got) != string(raw) {
				t.Fatalf("admitted domain rewritten: %s, %v", got, err)
			}
		})
	}
}

func TestMigrationAdoptionRejectsRewrittenWindowsTiming(t *testing.T) {
	e, layout, raw := migrationTimingLayout(t, migrationTimingProfiles()["legacy"])
	rewritten, err := applyGuestTiming(raw, migrationTimingProfiles()["synthetic"])
	if err != nil {
		t.Fatal(err)
	}
	fakeCommand(t, "virsh", "exit 2")
	if _, err := e.AdoptMigratedVM(context.Background(), "rewritten-timing", layout.Spec, layout, rewritten, nil); err == nil || !strings.Contains(err.Error(), "does not preserve") {
		t.Fatalf("rewritten live target timing was accepted: %v", err)
	}
	if _, ok := e.JournaledCommand(MigrationJournalID("rewritten-timing")); ok {
		t.Fatal("rewritten live target was admitted")
	}
}

func TestMigrationPreservesTimingAfterGuestOSRelabel(t *testing.T) {
	for _, guestOS := range []string{"linux", "other"} {
		for _, observe := range []bool{false, true} {
			t.Run(guestOS+map[bool]string{false: "/journal", true: "/native"}[observe], func(t *testing.T) {
				timing := migrationTimingProfiles()["synthetic"]
				source, layout, raw := migrationTimingLayout(t, timing)
				layout.Spec.GuestOS = guestOS
				layout.Spec.Revision = 1
				saveMigrationJournal(t, source, managedJournal{Command: protocol.Command{OperationID: "relabelled-timing", Kind: "vm-update", VM: &layout.Spec}, Domain: raw, Disks: layout.Disks, DiskChains: layout.DiskChains, Targets: layout.Targets, MediaTarget: layout.MediaTarget, DriversTarget: layout.DriversTarget})
				fakeCommand(t, "virsh", `shift 2
case "$1" in
domcapabilities) echo '`+migrationTimingCaps+`' ;;
dumpxml) cat <<'DOMAIN'
`+string(raw)+`
DOMAIN
;;
domstate) echo running ;;
*) exit 2 ;;
esac`)
				exported, err := source.MigrationLayout(context.Background(), layout.Spec.ID, observe, "")
				if err != nil || !reflect.DeepEqual(exported.GuestTiming, timing) {
					t.Fatalf("relabelled guest lost exported timing: %#v, %v", exported.GuestTiming, err)
				}
				target := migrationEngine(t)
				arrival, err := target.MigrationDomainXML(context.Background(), layout.Spec, exported)
				if err != nil {
					t.Fatal(err)
				}
				var domain managedDomain
				if xml.Unmarshal(arrival, &domain) != nil || !reflect.DeepEqual(guestTimingFromDomain(domain), timing) {
					t.Fatalf("relabelled guest lost target timing: %s", arrival)
				}
				if _, err := target.AdoptMigratedVM(context.Background(), "relabelled-arrival", layout.Spec, exported, arrival, nil); err != nil {
					t.Fatalf("relabelled guest adoption: %v", err)
				}
			})
		}
	}
}

func TestMigrationOrdinaryLinuxTimingDoesNotAddNativeQueries(t *testing.T) {
	e, layout, raw := migrationTimingLayout(t, &GuestTiming{})
	layout.Spec.GuestOS = "linux"
	saveMigrationJournal(t, e, managedJournal{Command: protocol.Command{OperationID: "linux-timing", Kind: "vm-create", VM: &layout.Spec}, Domain: raw, Disks: layout.Disks, DiskChains: layout.DiskChains, Targets: layout.Targets, MediaTarget: layout.MediaTarget, DriversTarget: layout.DriversTarget})
	fakeCommand(t, "virsh", "exit 2")
	got, err := e.MigrationLayout(context.Background(), layout.Spec.ID, true, "")
	if err != nil || got.GuestTiming != nil {
		t.Fatalf("ordinary Linux export added a timing query or profile: %#v, %v", got.GuestTiming, err)
	}
}
