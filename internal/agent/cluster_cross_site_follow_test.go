// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// followLab is the cross-site lab with a second destination host, B, that a master change hands
// the destination's records to. B's listener answers from those records under B's own certificate;
// the accepting host, A, then answers as the member it became.
type followLab struct {
	*crossSiteLab
	b        protocol.CrossSiteMember
	bAsked   atomic.Int32
	accepted protocol.CrossSiteAccept
}

func newFollowLab(t *testing.T, state string) *followLab {
	f := &followLab{crossSiteLab: newCrossSiteLab(t, state)}
	f.b = pinnedListener(t, "dst-2", func(w http.ResponseWriter, r *http.Request) {
		f.bAsked.Add(1)
		ClusterPeerHandler(f.dst).ServeHTTP(w, r)
	})
	return f
}

// pinnedListener serves handler over TLS with hostID's own cluster certificate and answers how a
// source reaches it.
func pinnedListener(t *testing.T, hostID string, handler http.HandlerFunc) protocol.CrossSiteMember {
	t.Helper()
	identity := peerStore(t, hostID, "cluster-"+hostID)
	if err := EnsureClusterMembership(identity); err != nil {
		t.Fatal(err)
	}
	config, err := ClusterPeerTLSConfig(identity)
	if err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterPeer(identity)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := certificateHash(state.CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	return protocol.CrossSiteMember{HostID: hostID, Origin: server.URL, PinSHA256: pin}
}

// demote makes A a member whose membership names master as the destination's master, as A is once
// it followed a master change. A master without an origin is one A cannot point the source to.
func (f *followLab) demote(master protocol.CrossSiteMember) {
	f.t.Helper()
	former := peerStore(f.t, "dst-1", "cluster-dst")
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(f.dst)
	clusterPeerMu.Unlock()
	if err != nil {
		f.t.Fatal(err)
	}
	membership := &state.Membership
	membership.MasterHostID = master.HostID
	membership.Members = append(membership.Members, protocol.ClusterMember{HostID: master.HostID, CertificateSHA256: cmpOr(master.PinSHA256, strings.Repeat("a", 64)),
		Generation: membership.Generation, Status: "ready", ObservedAt: time.Now().UTC(), PeerOrigin: master.Origin})
	if err = saveClusterPeer(former, state); err != nil {
		f.t.Fatal(err)
	}
	if _, err = Membership(former); err != nil {
		f.t.Fatal(err)
	}
	f.demoted.Store(former)
}

// start accepts the move and runs it until the copy is under way, held there.
func (f *followLab) start() {
	f.t.Helper()
	f.plane.hold = true
	f.accepted = f.mustAccept("accept-1")
	if len(f.accepted.Members) != 1 || f.accepted.Members[0].HostID != "dst-1" || f.accepted.Members[0].Origin != f.dstURL || f.accepted.Members[0].PinSHA256 != f.accepted.Control.PinSHA256 {
		f.t.Fatalf("the accept lists members %+v", f.accepted.Members)
	}
	if result := f.migrate("move-1", f.accepted); result.Status != "running" {
		f.t.Fatalf("migrate = %+v", result)
	}
	f.run(f.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
}

func (f *followLab) job() *crossSiteOutgoing {
	f.t.Helper()
	job, err := loadCrossSiteOutgoing(f.src, crossSiteLabVM)
	if err != nil || job == nil {
		f.t.Fatalf("job = %+v, %v", job, err)
	}
	return job
}

// During copy, a lost commit reply or cancellation, follow A's redirect to B with the
// same token and try B first on subsequent calls.
func TestCrossSiteSourceFollowsANewDestinationMaster(t *testing.T) {
	t.Run("mid-copy", func(t *testing.T) {
		f := newFollowLab(t, "running")
		f.start()
		f.demote(f.b)
		f.plane.hold = false
		job := f.run(f.src, crossSiteEnded)
		if job.Outcome != "succeeded" || job.Accept.Control.Origin != f.b.Origin || f.bAsked.Load() == 0 {
			t.Fatalf("job = %+v, B asked %d times", job, f.bAsked.Load())
		}
		if _, ok := f.dstRecord(); !ok || f.libvirt.state("dst-1", crossSiteLabVM) != "running" {
			t.Fatalf("destination record %v, guest %q", ok, f.libvirt.state("dst-1", crossSiteLabVM))
		}
		if _, ok := f.srcRecord(); ok {
			t.Fatal("the source still records the VM")
		}
	})
	t.Run("mid-commit", func(t *testing.T) {
		f := newFollowLab(t, "stopped")
		f.start()
		f.dropCommitReply = true
		f.plane.hold = false
		f.run(f.src, func(j *crossSiteOutgoing) bool { return j.CommitSent })
		f.dropCommitReply = false
		f.demote(f.b)
		job := f.run(f.src, crossSiteEnded)
		if job.Outcome != "succeeded" || job.Accept.Control.Origin != f.b.Origin {
			t.Fatalf("job = %+v", job)
		}
		if in, _, _ := readCrossSiteIncoming(f.dst, f.accepted.TransferID); in.Stage != crossSiteCommitted {
			t.Fatalf("destination record is %s", in.Stage)
		}
	})
	t.Run("mid-cancel", func(t *testing.T) {
		f := newFollowLab(t, "stopped")
		f.start()
		// A source master that adopted the job holds commit_sent, so only the destination's own
		// word that the transfer is cancelled unseals the VM.
		if _, err := updateCrossSiteOutgoing(f.src, crossSiteLabVM, func(j *crossSiteOutgoing) { j.CommitSent = true }); err != nil {
			t.Fatal(err)
		}
		f.demote(f.b)
		if result := f.cancel("cancel-1"); result.Status != "running" {
			t.Fatalf("cancel = %+v", result)
		}
		f.tick(f.src)
		job := f.job()
		if !job.Done || job.Outcome != "failed" || job.Accept.Control.Origin != f.b.Origin {
			t.Fatalf("job = %+v", job)
		}
		if record, ok := f.srcRecord(); !ok || record.PendingCrossSite != nil {
			t.Fatalf("the source record = %+v, %v", record, ok)
		}
		if in, _, _ := readCrossSiteIncoming(f.dst, f.accepted.TransferID); in.Stage != crossSiteCancelled {
			t.Fatalf("destination record is %s", in.Stage)
		}
	})
}

// A member that cannot name the master leaves the source to ask the other members it knows of.
func TestCrossSiteSourceAsksTheOtherMembersWithoutAHint(t *testing.T) {
	f := newFollowLab(t, "stopped")
	f.start()
	if _, err := updateCrossSiteOutgoing(f.src, crossSiteLabVM, func(j *crossSiteOutgoing) { j.Accept.Members = append(j.Accept.Members, f.b) }); err != nil {
		t.Fatal(err)
	}
	f.demote(protocol.CrossSiteMember{HostID: "dst-2"})
	f.plane.hold = false
	if job := f.run(f.src, crossSiteEnded); job.Outcome != "succeeded" || job.Accept.Control.Origin != f.b.Origin {
		t.Fatalf("job = %+v", job)
	}
}

// A destination host is trusted only with its own pinned certificate: a master named with a pin
// its certificate does not match, and a listed host whose certificate is not the listed one, are
// never sent the request, so neither can answer or name a master of its own. The move waits sealed.
func TestCrossSiteSourceTrustsOnlyPinnedDestinationHosts(t *testing.T) {
	f := newFollowLab(t, "stopped")
	f.start()
	var impostorAsked atomic.Int32
	var impostor protocol.CrossSiteMember
	impostor = pinnedListener(t, "dst-9", func(w http.ResponseWriter, r *http.Request) {
		impostorAsked.Add(1)
		writeCrossSiteAnswer(w, http.StatusServiceUnavailable, crossSiteRefusalBody{Error: crossSiteNotMasterText, Master: &impostor})
	})
	// The impostor is listed at its address with B's pin.
	listed := protocol.CrossSiteMember{HostID: "dst-9", Origin: impostor.Origin, PinSHA256: f.b.PinSHA256}
	if _, err := updateCrossSiteOutgoing(f.src, crossSiteLabVM, func(j *crossSiteOutgoing) { j.Accept.Members = append(j.Accept.Members, listed) }); err != nil {
		t.Fatal(err)
	}
	// A names B with the impostor's pin.
	f.demote(protocol.CrossSiteMember{HostID: "dst-2", Origin: f.b.Origin, PinSHA256: impostor.PinSHA256})
	f.plane.hold = false
	for range 6 {
		f.tick(f.src)
	}
	job := f.job()
	if job.Done || job.Stage != protocol.CrossSiteStageCommitting || job.Accept.Control.Origin != f.dstURL || f.bAsked.Load() != 0 || impostorAsked.Load() != 0 {
		t.Fatalf("job = %+v, B asked %d, impostor asked %d", job, f.bAsked.Load(), impostorAsked.Load())
	}
	if record, ok := f.srcRecord(); !ok || record.PendingCrossSite == nil {
		t.Fatal("the VM was unsealed")
	}
}

// Refresh membership from status replies so the source can find the master even if
// every host known at acceptance leaves.
func TestCrossSiteSourceLearnsDestinationMembersFromStatus(t *testing.T) {
	f := newFollowLab(t, "stopped")
	f.start()
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(f.dst)
	if err == nil {
		membership := &state.Membership
		membership.Members = append(membership.Members, protocol.ClusterMember{HostID: "dst-2", CertificateSHA256: f.b.PinSHA256,
			Generation: membership.Generation, Status: "ready", ObservedAt: time.Now().UTC(), PeerOrigin: f.b.Origin})
		err = saveClusterPeer(f.dst, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	setAgentSeam(t, &crossSiteMembersEvery, 0)
	f.tick(f.src)
	job := f.job()
	if len(job.Accept.Members) != 2 || job.Accept.Members[1] != f.b || job.Accept.Control.Token != f.accepted.Control.Token {
		t.Fatalf("the source knows members %+v", job.Accept.Members)
	}
	// The member list rides in the sealed replica with the job.
	if payload := crossSitePayload(t, f.src); len(payload.Jobs) != 1 || len(payload.Jobs[0].Accept.Members) != 2 {
		t.Fatalf("replicated jobs = %+v", payload.Jobs)
	}
}
