// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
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

func (l *haLab) membership() protocol.ClusterMembership {
	l.t.Helper()
	membership, err := Membership(l.master)
	if err != nil {
		l.t.Fatal(err)
	}
	return membership
}

func (l *haLab) setLeaseRepositories(ids ...string) {
	setLabStorageLease(l.t, l.master, labStorageLease("cluster-1", ids...))
}

// A VM started before the cluster's leases were prepared runs without them, and nothing would stop
// a second copy. Core restarts a silent host's VM only when its host confirmed, for this start,
// that the running VM holds its disk lease.
func TestClusterHARestartNeedsTheRunningVMsDiskLease(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer func(string, protocol.HAProbeRequest) (protocol.HAProbeResult, error)
		want   string // the refusal, "" to restart
	}{
		{"holds its lease", nil, ""},
		{"runs without its lease", func(string, protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
			return protocol.HAProbeResult{OK: true, VMState: "running"}, nil
		}, clusterHALeaseMissing},
		{"host never answered", func(string, protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
			return protocol.HAProbeResult{}, errors.New("no answer")
		}, clusterHALeaseUnconfirmed},
		{"VM was not running when asked", func(string, protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
			return protocol.HAProbeResult{VMState: "shut off", LeasesHeld: true}, nil
		}, clusterHALeaseUnconfirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newHALab(t, haOn)
			l.leaseAnswer = tc.answer
			l.fail("member-1", time.Hour)
			l.tick()
			job := l.job()
			if tc.want == "" {
				if job == nil || job.State != protocol.RecoveryJobRunning || l.finish().VMs[0].Stage != protocol.RecoveryStageStarted || len(l.started()) != 1 {
					t.Fatalf("a VM holding its lease was not restarted: %+v", job)
				}
				return
			}
			if job == nil || job.State != protocol.RecoveryJobFinished || len(job.VMs) != 1 || job.VMs[0].Stage != protocol.RecoveryStageFailed || !strings.Contains(job.VMs[0].Error, tc.want) {
				t.Fatalf("refusal = %+v, want %q", job, tc.want)
			}
			if got := l.record(); got.HostID != "member-1" || len(l.started()) != 0 {
				t.Fatalf("a refused VM moved or started: %+v", got)
			}
		})
	}
}

// What a host confirmed is about one start of the VM on one host with one set of leases: another
// start, a move or a disk added to the running VM leave the VM unconfirmed, and the silent host
// cannot be asked again.
func TestClusterHALeaseConfirmationEndsWithTheInstance(t *testing.T) {
	for name, change := range map[string]func(*clusterVMRecord){
		"started again": func(r *clusterVMRecord) { r.Epoch++ },
		"moved":         func(r *clusterVMRecord) { r.HostID = "member-2" },
		"disk added": func(r *clusterVMRecord) {
			r.Spec.Disks = append(r.Spec.Disks, protocol.VMDisk{Name: "extra", StorageID: "repo-2"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			l := newHALab(t, haOn)
			l.setLeaseRepositories("repo-1", "repo-2")
			l.fail("member-1", time.Hour)
			if reason := clusterHALeaseRefusal(l.master, l.record(), l.membership()); reason != "" {
				t.Fatalf("the confirmed VM was refused: %q", reason)
			}
			record := l.record()
			change(&record)
			if reason := clusterHALeaseRefusal(l.master, record, l.membership()); reason != clusterHALeaseUnconfirmed {
				t.Fatalf("a changed instance kept its confirmation: %q", reason)
			}
		})
	}
	t.Run("restarted VM on the silent host is refused", func(t *testing.T) {
		l := newHALab(t, haOn)
		l.fail("member-1", time.Hour)
		record := l.record()
		record.Epoch++
		writeClusterVMRecord(t, l.master, record)
		l.tick()
		if job := l.job(); job == nil || !strings.Contains(job.VMs[0].Error, clusterHALeaseUnconfirmed) || len(l.started()) != 0 {
			t.Fatalf("restarted without a confirmation for this start: %+v", job)
		}
	})
}

// A shared LVM disk is held by lvmlockd's exclusive activation, so a VM on one needs no lease
// confirmation and is never asked.
func TestClusterHASharedLVMDisksNeedNoLeaseConfirmation(t *testing.T) {
	l := newHALab(t, haOn)
	record := l.record()
	record.Spec.Disks = []protocol.VMDisk{{Name: "disk-0", StorageID: "repo-lvm"}}
	writeClusterVMRecord(t, l.master, record)
	l.ticks(2)
	if keys, err := clusterHALeaseKeys(record, l.membership()); err != nil || len(keys) != 0 {
		t.Fatalf("keys = %v %v", keys, err)
	}
	if reason := clusterHALeaseRefusal(l.master, record, l.membership()); reason != "" || len(l.leaseAsks) != 0 {
		t.Fatalf("a VM without NFS leases was asked or refused: %q %v", reason, l.leaseAsks)
	}
}

// The console shows a running VM that Core knows runs without its lease before any failure; a VM
// not confirmed yet is not reported, which only lasts until the next pass.
func TestClusterHARefusalsShowARunningVMWithoutItsLease(t *testing.T) {
	l := newHALab(t, haOn)
	reasons := func() map[string]string {
		return ClusterHARefusalsForCluster(l.master, l.membership(), haVMs(l.master))
	}
	l.leaseAnswer = func(string, protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
		return protocol.HAProbeResult{}, errors.New("no answer")
	}
	l.tick()
	if got := reasons(); len(got) != 0 {
		t.Fatalf("an unconfirmed VM was reported: %v", got)
	}
	l.leaseAnswer = func(string, protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
		return protocol.HAProbeResult{OK: true, VMState: "running"}, nil
	}
	l.tick()
	if got := reasons(); got[labVMA] != clusterHALeaseMissing || len(got) != 1 {
		t.Fatalf("refusals = %v", got)
	}
	record := l.record()
	record.State = "stopped"
	writeClusterVMRecord(t, l.master, record)
	if got := reasons(); len(got) != 0 {
		t.Fatalf("a stopped VM was reported: %v", got)
	}
}

// The host is asked for the keys of the VM's leased repositories when the master first sees the VM
// running, and again every few minutes; a host that does not answer is not asked.
func TestClusterHAAsksForLeasesOnASlowCadence(t *testing.T) {
	l := newHALab(t, haOn)
	var asked protocol.HAProbeRequest
	l.leaseAnswer = func(_ string, req protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
		asked = req
		return protocol.HAProbeResult{OK: true, VMState: "running", LeasesHeld: true}, nil
	}
	l.tick()
	key, err := vmhost.SanlockVMResourceKey(labVMA, "repo-1")
	if err != nil || asked.Kind != protocol.HAProbeVM || asked.VMID != labVMA || len(asked.LeaseKeys) != 1 || asked.LeaseKeys[0] != key {
		t.Fatalf("asked %+v %v", asked, err)
	}
	l.ticks(5)
	if len(l.leaseAsks) != 1 {
		t.Fatalf("asked again within the cadence: %v", l.leaseAsks)
	}
	l.now = l.now.Add(clusterHALeaseEvery)
	l.tick()
	if len(l.leaseAsks) != 2 {
		t.Fatalf("not asked again after the cadence: %v", l.leaseAsks)
	}
	l.silence("member-1", time.Hour)
	l.now = l.now.Add(clusterHALeaseEvery)
	l.tick()
	if len(l.leaseAsks) != 2 {
		t.Fatalf("a silent host was asked: %v", l.leaseAsks)
	}
}

// The master's request is bounded and checked where the member runs it, and only a running VM can
// hold a lease: the persistent definition of a stopped one lists its leases too.
func TestClusterHAProbeReadsTheLiveDomainForLeases(t *testing.T) {
	const vm = "11111111-2222-4333-a444-555555555555"
	key, err := vmhost.SanlockVMResourceKey(vm, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	script := `#!/bin/sh
shift 2 # --connect qemu:///system
case "$1" in
domstate) echo "$VMHOST_STATE";;
dumpxml) if [ "$3" = "--inactive" ]; then printf '<domain><devices><lease><lockspace>l</lockspace><key>%s</key><target path="/p" offset="0"/></lease></devices></domain>' "$VMHOST_KEY"; else printf "<domain id='7'><devices>%s</devices></domain>" "$VMHOST_LIVE"; fi;;
*) exit 1;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("VMHOST_KEY", key)
	probe := func(state, live string, keys ...string) bool {
		t.Setenv("VMHOST_STATE", state)
		t.Setenv("VMHOST_LIVE", live)
		result, err := runHAProbe(context.Background(), nil, protocol.HAProbeRequest{Kind: protocol.HAProbeVM, VMID: vm, LeaseKeys: keys})
		if err != nil {
			t.Fatal(err)
		}
		return result.LeasesHeld
	}
	lease := `<lease><lockspace>l</lockspace><key>` + key + `</key><target path="/p" offset="0"/></lease>`
	if !probe("running", lease, key) {
		t.Fatal("a running VM with its lease in the live definition was not confirmed")
	}
	if probe("running", "", key) {
		t.Fatal("a lease only in the persistent definition was confirmed")
	}
	if probe("shut off", lease, key) {
		t.Fatal("a stopped VM was confirmed")
	}
	if !probe("running", "") {
		t.Fatal("a VM asked for no lease was not confirmed")
	}
	for name, keys := range map[string][]string{"not a key": {"../x"}, "too many": slices.Repeat([]string{key}, haMaxLeaseKeys+1)} {
		if _, err := runHAProbe(context.Background(), nil, protocol.HAProbeRequest{Kind: protocol.HAProbeVM, VMID: vm, LeaseKeys: keys}); err == nil {
			t.Errorf("%s: the member ran an invalid request", name)
		}
	}
}
