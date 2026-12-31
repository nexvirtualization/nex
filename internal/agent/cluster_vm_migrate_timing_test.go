// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type timingMigrateLibvirt struct {
	*fakeMigrateLibvirt
	profile *vmhost.GuestTiming
}

func (f *timingMigrateLibvirt) export(ctx context.Context, s *Store, step clusterVMMigrateStep) (vmhost.MigrationLayout, error) {
	layout, err := f.fakeMigrateLibvirt.export(ctx, s, step)
	layout.GuestTiming = f.profile
	return layout, err
}

func TestWindowsMigrationRefusesUnknownOwnerTiming(t *testing.T) {
	for _, offline := range []bool{false, true} {
		t.Run(map[bool]string{false: "export", true: "cached-owner"}[offline], func(t *testing.T) {
			owner := "master-1"
			if offline {
				owner = "member-1"
			}
			l := newMigrateLab(t, owner, "stopped")
			record := l.record()
			record.Spec.GuestOS = "windows"
			layout, err := l.libvirt.export(context.Background(), l.host(record.HostID), clusterVMMigrateStep{VMID: record.VMID, Spec: &record.Spec})
			if err != nil {
				t.Fatal(err)
			}
			record.Layout = &layout
			writeClusterVMRecord(t, l.master, record)
			var resultError string
			if offline {
				l.powerOff("member-1")
				result := l.moveConfirmedOff("move-unknown-timing", "master-1")
				resultError = result.Error
				if result.Status == "succeeded" {
					t.Fatal("missing cached timing succeeded")
				}
			} else {
				result := l.move("move-unknown-timing", "member-1")
				resultError = result.Error
				if result.Status == "succeeded" {
					t.Fatal("missing exported timing succeeded")
				}
			}
			if !strings.Contains(resultError, "refresh its owner layout") || l.libvirt.called("member-1:import") != 0 || l.libvirt.called("master-1:import") != 0 {
				t.Fatalf("unknown profile was not refused before import: %s, calls %v", resultError, l.libvirt.calls)
			}
		})
	}
}

func TestWindowsMigrationRetainsObservedTimingInMasterLayout(t *testing.T) {
	profiles := map[string]string{
		"absent":    `{}`,
		"legacy":    `{"hyperv":{"mode":"custom","relaxed":{"state":"on"},"vapic":{"state":"on"},"spinlocks":{"state":"on","retries":8191}},"clock":{"offset":"localtime"}}`,
		"synthetic": `{"hyperv":{"mode":"custom","relaxed":{"state":"on"},"vapic":{"state":"on"},"spinlocks":{"state":"on","retries":8191},"vpindex":{"state":"on"},"synic":{"state":"on"},"stimer":{"state":"on"}},"clock":{"offset":"localtime","timers":[{"name":"hypervclock","present":"yes"}]}}`,
	}
	for name, encoded := range profiles {
		for _, state := range []string{"stopped", "running"} {
			t.Run(name+"/"+state, func(t *testing.T) {
				l := newMigrateLab(t, "master-1", state)
				var timing vmhost.GuestTiming
				if err := json.Unmarshal([]byte(encoded), &timing); err != nil {
					t.Fatal(err)
				}
				clusterVMMigrateNative = &timingMigrateLibvirt{fakeMigrateLibvirt: l.libvirt, profile: &timing}
				record := l.record()
				record.Spec.GuestOS = "windows"
				writeClusterVMRecord(t, l.master, record)
				result := l.move("move-preserved-timing", "member-1")
				if result.Status != "succeeded" {
					t.Fatalf("migration: %+v", result)
				}
				got := l.record()
				if got.HostID != "member-1" || got.Layout == nil || !reflect.DeepEqual(got.Layout.GuestTiming, &timing) {
					t.Fatalf("master lost observed timing after cutover: %+v", got.Layout)
				}
			})
		}
	}
}

func windowsTimingXML(vmID string) []byte {
	return []byte(`<domain type="kvm"><uuid>` + vmID + `</uuid><features><hyperv mode="custom"><relaxed state="on"/><vapic state="on"/><spinlocks state="on" retries="8191"/></hyperv></features><clock offset="localtime"/></domain>`)
}

func beginTimingReplay(t *testing.T, l *migrateLab, operationID string) clusterVMRecord {
	t.Helper()
	record := l.record()
	record.Spec.GuestOS = "windows"
	writeClusterVMRecord(t, l.master, record)
	if outcome, err := beginClusterVMMigration(context.Background(), l.master, operationID, protocol.ClusterVMMigrateRequest{VMID: record.VMID, TargetHostID: "member-1"}); err != nil || outcome != nil {
		t.Fatalf("begin replay: %+v, %v", outcome, err)
	}
	record = l.record()
	layout := manifestLayout(record.Spec)
	record.PendingMigration.Layout = &layout
	record.PendingMigration.Stage = clusterVMMigrateTargetDefined
	writeClusterVMRecord(t, l.master, record)
	return record
}
