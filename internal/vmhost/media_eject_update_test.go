// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestMediaEjectOnly(t *testing.T) {
	before := managedTestVM()
	before.MediaID, before.DriversMediaID, before.StartAfterCreate = "install", "drivers", true
	for _, drive := range []string{protocol.InstallDrive, protocol.DriversDrive} {
		after := protocol.ApplyVMMedia(before, "eject", drive, "")
		after.Revision, after.StartAfterCreate = before.Revision+1, false
		if got := mediaEjectOnly(before, after); got != drive {
			t.Fatalf("drive %s: %s", drive, got)
		}
		after.Description = "also changed"
		if mediaEjectOnly(before, after) != "" {
			t.Fatal("accepted unrelated edit")
		}
	}
}

func TestMediaEjectUpdatePreservesOtherResourcesAndRecovers(t *testing.T) {
	for _, mode := range []string{"success", "success-stopped", "success-drivers", "config-only", "refused", "live-loaded", "drift", "paused", "pause-after"} {
		t.Run(mode, func(t *testing.T) {
			success := strings.HasPrefix(mode, "success") || mode == "config-only"
			drive, other := protocol.InstallDrive, protocol.DriversDrive
			if mode == "success-drivers" {
				drive, other = other, drive
			}
			dir := t.TempDir()
			e := NewManaged(filepath.Join(dir, "journal"))
			if err := os.MkdirAll(e.stateDir, 0700); err != nil {
				t.Fatal(err)
			}
			e.observeChains = func(context.Context, []managedJournal, managedJournal) ([][]string, error) {
				return nil, errors.New("eject must not inspect disks")
			}
			before := managedTestVM()
			before.MediaID, before.DriversMediaID, before.StartAfterCreate = "install", "drivers", true
			raw, err := managedDomainXML(before, []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}, []string{"/unavailable/disk.qcow2"}, []string{"vda"}, "sda", "/unavailable/install.iso", "sdb", "/unavailable/drivers.iso", firmwareVariablesPath(before.ID))
			if err != nil {
				t.Fatal(err)
			}
			cur := managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &before}, Result: protocol.Result{OperationID: "create", Status: "succeeded"}, Domain: raw, Disks: []string{"/unavailable/disk.qcow2"}, DiskChains: [][]string{{"/unavailable/disk.qcow2"}}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb", MediaPath: "/unavailable/install.iso", DriversPath: "/unavailable/drivers.iso"}
			if err = e.save(cur); err != nil {
				t.Fatal(err)
			}
			var domain managedDomain
			xml.Unmarshal(raw, &domain)
			cdromDrives(domain)[drive].Source = nil
			empty, _ := xml.Marshal(domain)
			// The guest already ejected the driver ISO; ejecting install media must leave it empty.
			cdromDrives(domain)[other].Source = nil
			liveEmpty, _ := xml.Marshal(domain)
			xml.Unmarshal(raw, &domain)
			cdromDrives(domain)[other].Source = nil
			if mode == "config-only" {
				cdromDrives(domain)[drive].Source = nil
			}
			liveBefore, _ := xml.Marshal(domain)
			if mode == "drift" {
				domain.Name = "changed-outside-nex"
				raw, _ = xml.Marshal(domain)
			}
			for name, data := range map[string][]byte{"persistent": raw, "live": liveBefore, "empty": empty, "live-empty": liveEmpty} {
				if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("EJECT_FIXTURE", dir)
			t.Setenv("EJECT_MODE", mode)
			fakeCommand(t, "virsh", `echo "$@" >> "$EJECT_FIXTURE/calls"
case "$*" in
*domstate*)
  if test "$EJECT_MODE" = paused || { test "$EJECT_MODE" = pause-after && test -f "$EJECT_FIXTURE/changed"; }; then echo paused
  elif test "$EJECT_MODE" = success-stopped; then echo 'shut off'; else echo running; fi;;
*dominfo*) echo 'Autostart: disable';;
*dumpxml*--inactive*) cat "$EJECT_FIXTURE/persistent";;
*dumpxml*) cat "$EJECT_FIXTURE/live";;
*change-media*)
  test "$EJECT_MODE" = refused && exit 1
  touch "$EJECT_FIXTURE/changed"
  cp "$EJECT_FIXTURE/empty" "$EJECT_FIXTURE/persistent"
  test "$EJECT_MODE" = live-loaded || cp "$EJECT_FIXTURE/live-empty" "$EJECT_FIXTURE/live";;
*) exit 1;;
esac`)
			after := protocol.ApplyVMMedia(before, "eject", drive, "")
			after.Revision, after.StartAfterCreate = before.Revision+1, false
			j := managedJournal{Command: protocol.Command{OperationID: "eject", Kind: "vm-update", VM: &after}, Result: protocol.Result{OperationID: "eject", Status: "pending"}, Stage: "validating"}
			err = e.update(context.Background(), &j, []managedJournal{cur})
			if (err == nil) != success {
				t.Fatalf("mode %s: %v", mode, err)
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			untouched := "sdb --force"
			if drive == protocol.DriversDrive {
				untouched = "sda --force"
			}
			if strings.Contains(string(calls), untouched) || strings.Contains(string(calls), "--update") {
				t.Fatalf("touched the unrelated driver tray: %s", calls)
			}
			if (mode == "config-only" || mode == "success-stopped") && strings.Contains(string(calls), "--live") {
				t.Fatalf("ejected a live tray that did not need changing: %s", calls)
			}
			if mode == "drift" || mode == "paused" {
				if strings.Contains(string(calls), "change-media") {
					t.Fatal("ejected despite predecessor drift")
				}
				return
			}
			// Recover the durable boundary after a lost reply, requiring both trays' target state.
			pending, err := e.readJournal("eject.json")
			if err != nil || pending.Stage != "ejecting-media" || !updateObservable(pending.Stage) {
				t.Fatalf("missing durable eject boundary: %s %v", pending.Stage, err)
			}
			err = e.observeDefinition(context.Background(), pending, "shut off")
			if (err == nil) != success {
				t.Fatalf("recovery accepted unconfirmed eject: %v", err)
			}
			if success {
				j.Result.Status = "succeeded"
				if err = e.save(j); err != nil {
					t.Fatal(err)
				}
				evidence, err := e.SuccessfulVMUpdateEvidence(context.Background(), before.ID)
				if err != nil || !reflect.DeepEqual(evidence.Previous, before) || !reflect.DeepEqual(evidence.Current, after) {
					t.Fatalf("lost exact revision evidence: %+v %v", evidence, err)
				}
			} else if mode != "pause-after" {
				if err = os.WriteFile(filepath.Join(dir, "persistent"), cur.Domain, 0600); err != nil {
					t.Fatal(err)
				}
				if err = os.Remove(filepath.Join(e.stateDir, "eject.json")); err != nil {
					t.Fatal(err)
				}
				result, err := e.Execute(context.Background(), j.Command, nil)
				if err != nil || result.Status != "needs_attention" {
					t.Fatalf("uncertain eject reported as terminal failure: %+v %v", result, err)
				}
			}
		})
	}
}

func TestMediaEjectKeepsRetainedOwnershipOnPredecessor(t *testing.T) {
	for _, release := range []bool{false, true} {
		t.Run(map[bool]string{false: "unreleased", true: "released"}[release], func(t *testing.T) {
			l := newReleaseRetainedLab(t, "shut off")
			cur, err := l.e.readJournal("replace-1.json")
			if err != nil {
				t.Fatal(err)
			}
			cur.Retained = []string{l.original}
			cur.Command.VM.MediaID = "install"
			cur.MediaTarget, cur.MediaPath = "sda", "/unavailable/install.iso"
			cur.TPMContainer = "preserved-container"
			cur.DriversTarget = "sdb"
			cur.Domain, err = managedDomainXML(*cur.Command.VM, []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}, cur.Disks, cur.Targets, cur.MediaTarget, cur.MediaPath, cur.DriversTarget, "", firmwareVariablesPath(l.vm.ID))
			if err != nil {
				t.Fatal(err)
			}
			if err = l.e.save(cur); err != nil {
				t.Fatal(err)
			}
			if release {
				if result := l.release(t, "release-1", l.vm.Name); result.Status != "succeeded" {
					t.Fatalf("release: %+v", result)
				}
			}
			check := func() {
				t.Helper()
				js, err := l.e.journals()
				if err != nil {
					t.Fatal(err)
				}
				if got := hasRetainedOriginals(js, l.vm.ID); got != !release {
					t.Fatalf("retained originals = %v, release = %v", got, release)
				}
				deps := storageContentDependencies(js, "s")
				found := false
				for _, dep := range deps {
					if dep == "retained disk for VM "+l.vm.ID {
						found = true
					}
				}
				if found != !release {
					t.Fatalf("retained storage dependency = %v, release = %v: %v", found, release, deps)
				}
			}
			check()
			dir := t.TempDir()
			var domain managedDomain
			if err := xml.Unmarshal(cur.Domain, &domain); err != nil {
				t.Fatal(err)
			}
			cdromDrives(domain)[protocol.InstallDrive].Source = nil
			empty, err := xml.Marshal(domain)
			if err != nil {
				t.Fatal(err)
			}
			for name, data := range map[string][]byte{"persistent": cur.Domain, "empty": empty} {
				if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("EJECT_FIXTURE", dir)
			fakeCommand(t, "virsh", `case "$*" in
*domstate*) echo 'shut off';;
*dominfo*) echo 'Autostart: disable';;
*dumpxml*) cat "$EJECT_FIXTURE/persistent";;
*change-media*) cp "$EJECT_FIXTURE/empty" "$EJECT_FIXTURE/persistent";;
*) exit 1;;
esac`)
			after := protocol.ApplyVMMedia(*cur.Command.VM, "eject", protocol.InstallDrive, "")
			after.Revision++
			j := managedJournal{Command: protocol.Command{OperationID: "eject", Kind: "vm-update", VM: &after}, Result: protocol.Result{OperationID: "eject", Status: "pending"}}
			if err := l.e.updateMediaEject(context.Background(), &j, cur, protocol.InstallDrive); err != nil {
				t.Fatal(err)
			}
			if len(j.Retained) != 0 || j.TPMContainer != cur.TPMContainer || !reflect.DeepEqual(j.DiskChains, cur.DiskChains) {
				t.Fatalf("eject changed ownership or live resources: %+v", j)
			}
			j.Result.Status = "succeeded"
			if err := l.e.save(j); err != nil {
				t.Fatal(err)
			}
			check()
		})
	}
}
