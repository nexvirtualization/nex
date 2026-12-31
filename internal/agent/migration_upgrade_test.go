// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"testing"
)

func TestMigrationSettlementExemptionRequiresExactDurableCutover(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	record := beginTimingReplay(t, l, "bound-adoption-check")
	p := record.PendingMigration
	p.Live, p.Stage, p.TargetDomain = true, clusterVMMigrateReleaseSource, windowsTimingXML(record.VMID)
	writeClusterVMRecord(t, l.master, record)
	step := clusterVMMigrateStep{Step: "adopt", OperationID: p.OperationID, VMID: record.VMID, Spec: &p.Next, Layout: p.Layout, Domain: p.TargetDomain}
	for _, tc := range []struct {
		name   string
		change func(*clusterVMMigrateStep)
		want   bool
	}{
		{"bound", func(*clusterVMMigrateStep) {}, true},
		{"new-admission", func(s *clusterVMMigrateStep) { s.Step = "admit" }, false},
		{"definition-without-domain", func(s *clusterVMMigrateStep) { s.Domain = nil }, false},
		{"different-layout", func(s *clusterVMMigrateStep) { layout := *s.Layout; layout.MediaTarget = "changed"; s.Layout = &layout }, false},
		{"different-operation", func(s *clusterVMMigrateStep) { s.OperationID = "other-move" }, false},
		{"different-domain", func(s *clusterVMMigrateStep) { s.Domain = []byte("<domain/>") }, false},
		{"different-spec", func(s *clusterVMMigrateStep) { spec := *s.Spec; spec.Name = "changed"; s.Spec = &spec }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := step
			tc.change(&candidate)
			got, err := clusterVMMigrateBoundAdoption(l.master, candidate)
			if err != nil || got != tc.want {
				t.Fatalf("settlement binding = %t, %v; want %t", got, err, tc.want)
			}
		})
	}
	p.Stage = clusterVMMigrateTargetDefined
	writeClusterVMRecord(t, l.master, record)
	if got, err := clusterVMMigrateBoundAdoption(l.master, step); err != nil || got {
		t.Fatalf("precutover move exempted: %t, %v", got, err)
	}
}
