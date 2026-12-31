// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// labWatchdogs makes each host report the watchdog the table gives it. A host with no entry
// reports none, which is what a machine without a watchdog device does.
func labWatchdogs(t *testing.T, byHost map[string]protocol.ClusterHostWatchdog) {
	t.Helper()
	previous := localWatchdog
	localWatchdog = func(s *Store) protocol.ClusterHostWatchdog {
		if w, ok := byHost[s.State.HostID]; ok {
			return w
		}
		return protocol.ClusterHostWatchdog{Kind: protocol.ClusterWatchdogNone}
	}
	t.Cleanup(func() { localWatchdog = previous })
}

// advertiseAs posts one advertisement over a host's own authenticated peer client, which is
// how the master learns which host is speaking.
func advertiseAs(t *testing.T, lab *transferLab, host *Store, body map[string]any) (int, string) {
	t.Helper()
	client, err := ClusterPeerClient(host, lab.origin["master-1"])
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	b, _ := json.Marshal(body)
	resp, err := client.Post(lab.origin["master-1"]+"/api/v1/cluster/advertise", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return resp.StatusCode, string(out)
}

func hardwareWatchdog() protocol.ClusterHostWatchdog {
	return protocol.ClusterHostWatchdog{Kind: protocol.ClusterWatchdogHardware, Device: "watchdog0",
		Driver: "iTCO_wdt", TimeoutSeconds: 30}
}

// watchdogMemberRow is the master's recorded row for one host.
func watchdogMemberRow(t *testing.T, master *Store, hostID string) protocol.ClusterMember {
	t.Helper()
	for _, member := range peerState(t, master).Membership.Members {
		if member.HostID == hostID {
			return member
		}
	}
	t.Fatalf("the master has no row for %s", hostID)
	return protocol.ClusterMember{}
}

// Each host reports its watchdog while it can still answer. Unchanged reports
// must not trigger another round of membership signing and replication.
func TestAHostsWatchdogReachesTheMastersMembership(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	labWatchdogs(t, map[string]protocol.ClusterHostWatchdog{
		"master-1": hardwareWatchdog(),
		"member-1": {Kind: protocol.ClusterWatchdogSoftware, Device: "watchdog0", Driver: "softdog", TimeoutSeconds: 60},
	})
	before := peerState(t, master).Membership.Generation

	for _, host := range []*Store{master, member} {
		if err := ReportClusterWatchdog(context.Background(), host); err != nil {
			t.Fatalf("%s could not report its watchdog: %v", host.State.HostID, err)
		}
	}
	if got := watchdogMemberRow(t, master, "master-1").Watchdog; got == nil || *got != hardwareWatchdog() {
		t.Fatalf("the master's own watchdog = %#v", got)
	}
	if got := watchdogMemberRow(t, master, "member-1").Watchdog; got == nil || got.Kind != protocol.ClusterWatchdogSoftware {
		t.Fatalf("the member's watchdog = %#v", got)
	}
	if peerState(t, master).Membership.Generation != before {
		t.Fatal("recording a watchdog moved the membership generation")
	}

	// Twenty more passes with the same finding write nothing at all.
	digest := peerState(t, master).AuthorityDigest
	for i := 0; i < 20; i++ {
		for _, host := range []*Store{master, member} {
			if err := ReportClusterWatchdog(context.Background(), host); err != nil {
				t.Fatal(err)
			}
		}
	}
	if state := peerState(t, master); state.Membership.Generation != before || state.AuthorityDigest != digest {
		t.Fatal("unchanged watchdog reports moved the cluster's authority")
	}

	// A BIOS change or module load can make a hardware watchdog available between reports.
	labWatchdogs(t, map[string]protocol.ClusterHostWatchdog{"master-1": hardwareWatchdog(), "member-1": hardwareWatchdog()})
	if err := ReportClusterWatchdog(context.Background(), member); err != nil {
		t.Fatal(err)
	}
	if got := watchdogMemberRow(t, master, "member-1").Watchdog; got == nil || got.Kind != protocol.ClusterWatchdogHardware {
		t.Fatalf("a changed watchdog was not recorded: %#v", got)
	}
}

// The master validates the watchdog kind and binds the report to the host
// identified by the peer certificate.
func TestAMemberCannotAdvertiseAnInvalidOrForeignWatchdog(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	if status, _ := advertiseAs(t, lab, member, map[string]any{"watchdog": map[string]any{"kind": "titanium"}}); status != 400 {
		t.Fatalf("an unsupported watchdog kind was accepted with %d", status)
	}
	if watchdogMemberRow(t, master, "member-1").Watchdog != nil {
		t.Fatal("a refused watchdog report was recorded anyway")
	}
	// A valid report from the member is credited to the member, whatever it names.
	if status, body := advertiseAs(t, lab, member, map[string]any{"watchdog": hardwareWatchdog()}); status != 204 {
		t.Fatalf("a member could not advertise its own watchdog: %d %s", status, body)
	}
	if got := watchdogMemberRow(t, master, "member-1").Watchdog; got == nil || got.Kind != protocol.ClusterWatchdogHardware {
		t.Fatalf("the member's own report was not recorded: %#v", got)
	}
	if watchdogMemberRow(t, master, "master-1").Watchdog != nil {
		t.Fatal("a member's report was written onto another host's row")
	}
}
