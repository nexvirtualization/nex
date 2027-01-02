// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const nestedAMDCPU = `<cpu><model>EPYC</model><vendor>AMD</vendor></cpu>`

func TestNestedVirtualizationMove(t *testing.T) {
	for _, tc := range []struct {
		name, state, cpu string
		nested           *bool
		refusal          string
	}{
		{"AMD", "running", nestedAMDCPU, ptr(true), "This VM uses nested virtualization, which can't move live on AMD. Shut it down to move it."},
		{"AMD to Intel", "running", nestedAMDCPU, ptr(true), "This VM uses nested virtualization, which can't move live on AMD. Shut it down to move it."},
		{"Intel", "running", labSourceCPU, ptr(true), ""},
		{"stopped", "stopped", nestedAMDCPU, ptr(true), ""},
		{"absent", "running", nestedAMDCPU, nil, ""},
		{"off", "running", nestedAMDCPU, ptr(false), ""},
		{"unreadable", "running", "", ptr(true), "read the processor"},
		{"missing vendor", "running", "<cpu/>", ptr(true), "read the processor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newMigrateLab(t, "master-1", tc.state)
			record := l.record()
			record.Spec.CPU.Model, record.Spec.CPU.Nested = "host-passthrough", tc.nested
			writeClusterVMRecord(t, l.master, record)
			setAgentSeam(t, &clusterVMMigrationSourceCPU, func(context.Context, *Store, protocol.ClusterMembership, string, protocol.VMCreateSpec) (string, error) {
				return tc.cpu, nil
			})
			if tc.name == "AMD to Intel" {
				setAgentSeam(t, &clusterMigrationHostVendor, func(_ context.Context, _ *Store, _ protocol.ClusterMembership, host string) (string, error) {
					if host == "master-1" {
						return "AMD", nil
					}
					return "Intel", nil
				})
			}
			calls := compareCalls(t, nil)
			result := l.move("move-1", "member-1")
			if tc.refusal != "" {
				if result.Status != "failed" || !strings.Contains(result.Error, tc.refusal) || l.record().HostID != "master-1" || l.libvirt.state("master-1", labVMA) != "running" || len(*calls) != 0 {
					t.Fatalf("expected refusal %q with VM still running, got %+v, compares %q", tc.refusal, result, *calls)
				}
				return
			}
			if result.Status != "succeeded" || l.record().HostID != "member-1" || (len(*calls) == 1) != (tc.state == "running") {
				t.Fatalf("move = %+v, compares %q", result, *calls)
			}
		})
	}
}

// Every cross-site transfer stops the VM before export, including one requested while running.
func TestNestedVirtualizationCrossSite(t *testing.T) {
	for _, tc := range []struct{ name, state, cpu string }{
		{"stopped AMD", "stopped", nestedAMDCPU},
		{"AMD", "running", nestedAMDCPU},
		{"Intel", "running", labSourceCPU},
		{"unreadable", "running", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newCrossSiteLab(t, tc.state)
			record, _ := l.srcRecord()
			record.Spec.CPU.Model, record.Spec.CPU.Nested = "host-passthrough", ptr(true)
			l.host.specs[crossSiteLabVM] = record.Spec
			writeClusterVMRecord(t, l.src, record)
			setAgentSeam(t, &clusterVMMigrationSourceCPU, func(context.Context, *Store, protocol.ClusterMembership, string, protocol.VMCreateSpec) (string, error) {
				if tc.cpu == "" {
					return "", errors.New("cannot read the processor")
				}
				return tc.cpu, nil
			})
			l.host.during = func(call string) {
				if call == "export" && l.libvirt.state("src-1", crossSiteLabVM) != "shut off" {
					t.Error("VM still running at export")
				}
			}
			if result := l.migrate("move-1", l.mustAccept("accept-1")); result.Status != "running" {
				t.Fatalf("move = %+v", result)
			}
			job := l.run(l.src, crossSiteEnded)
			dst, ok := l.dstRecord()
			if job.Outcome != "succeeded" || !ok || dst.Spec.CPU.Nested == nil || !*dst.Spec.CPU.Nested || l.host.called("export") == 0 {
				t.Fatalf("stopped transfer = %s, %s, CPU %+v", job.Outcome, job.Error, dst.Spec.CPU)
			}
		})
	}
}

func TestNestedVirtualizationMoveAMDRefusesBeforeTargetVendor(t *testing.T) {
	const refusal = "This VM uses nested virtualization, which can't move live on AMD. Shut it down to move it."
	l := newMigrateLab(t, "master-1", "running")
	record := l.record()
	record.Spec.CPU.Model, record.Spec.CPU.Nested = "host-passthrough", ptr(true)
	writeClusterVMRecord(t, l.master, record)

	targetQueried := false
	setAgentSeam(t, &clusterMigrationHostVendor, func(_ context.Context, _ *Store, _ protocol.ClusterMembership, host string) (string, error) {
		if host == "master-1" {
			return "AMD", nil
		}
		targetQueried = true
		return "", errors.New("target vendor unreadable")
	})

	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	pending := &clusterVMPendingMigration{SourceHostID: "master-1", TargetHostID: "member-1", Next: record.Spec}
	_, err = clusterVMMigrationCPU(context.Background(), l.master, membership, labVMA, pending, true)
	if err == nil || !strings.Contains(err.Error(), refusal) || !errors.Is(err, errClusterVMMigrationTargetRefused) {
		t.Fatalf("clusterVMMigrationCPU = %v, want targetRefusal(%q)", err, refusal)
	}
	if targetQueried {
		t.Fatal("clusterVMMigrationCPU queried target vendor despite AMD nested live-move refusal")
	}

	calls := compareCalls(t, nil)
	result := l.move("move-1", "member-1")
	if result.Status != "failed" || !strings.Contains(result.Error, refusal) || l.record().HostID != "master-1" || l.libvirt.state("master-1", labVMA) != "running" || len(*calls) != 0 {
		t.Fatalf("move = %+v, compares %q", result, *calls)
	}
	if targetQueried {
		t.Fatal("move queried target vendor despite AMD nested live-move refusal")
	}
}

func TestNestedVirtualizationMovePreview(t *testing.T) {
	const refusal = "This VM uses nested virtualization, which can't move live on AMD. Shut it down to move it."
	for _, tc := range []struct {
		name, state, cpu string
		refusal          string
	}{
		{"AMD running", "running", nestedAMDCPU, refusal},
		{"AMD stopped", "stopped", nestedAMDCPU, ""},
		{"Intel running", "running", labSourceCPU, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newMigrateLab(t, "master-1", tc.state)
			record := l.record()
			record.Spec.CPU.Model, record.Spec.CPU.Nested = "host-passthrough", ptr(true)
			writeClusterVMRecord(t, l.master, record)
			setAgentSeam(t, &clusterVMMigrationSourceCPU, func(context.Context, *Store, protocol.ClusterMembership, string, protocol.VMCreateSpec) (string, error) {
				return tc.cpu, nil
			})
			calls := compareCalls(t, nil)
			req := protocol.ClusterRequest{
				RequestID: "preview-nested", ClusterID: "cluster-1", HostID: "master-1",
				Action: protocol.ClusterVMMovePreviewAction,
				VMMove: &protocol.ClusterVMMovePreviewRequest{VMID: labVMA, TargetHostID: "member-1"},
			}
			result := ExecuteClusterVMMovePreview(context.Background(), l.master, req)
			if result.Status != "succeeded" || result.VMMove == nil {
				t.Fatalf("preview = %+v", result)
			}
			if tc.refusal != "" {
				if !result.VMMove.Live || result.VMMove.Unchecked || !strings.Contains(result.VMMove.Blocker, tc.refusal) || len(*calls) != 0 {
					t.Fatalf("preview = %+v, compares %q, want blocker %q", result.VMMove, *calls, tc.refusal)
				}
				return
			}
			if result.VMMove.Blocker != "" || result.VMMove.Unchecked || result.VMMove.Live != (tc.state == "running") {
				t.Fatalf("preview = %+v", result.VMMove)
			}
		})
	}
}
