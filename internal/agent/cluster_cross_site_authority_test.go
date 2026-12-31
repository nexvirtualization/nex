// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// The unfinished job holds the destination's credential: it is sealed for one member at one
// generation, never appears in the plain replicated VM record, and a promoted master that opens it
// holds the same job and credential and can resume or cancel the move.
func TestCrossSiteJobsAreSealedPerMemberAndSurviveAMasterChange(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	accept := l.mustAccept("accept-1")
	l.migrate("move-1", accept)
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })

	keyPEM, _, err := peerKeyCSR("member-new")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := parsePeerSigningKey(keyPEM, "key")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := crossSiteReplicaPayload(l.src)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := sealCrossSiteJobs(payload, "cluster-src", "member-new", 5, &signer.PublicKey)
	if err != nil || wrapped == nil {
		t.Fatalf("sealed = %v, %v", wrapped, err)
	}
	for name, plain := range map[string]any{"the sealed value": wrapped, "the replicated VM record": clusterVMRecords(t, l.src)} {
		raw, _ := json.Marshal(plain)
		if strings.Contains(string(raw), accept.Control.Token) || strings.Contains(string(raw), accept.Receiver.Token) {
			t.Fatalf("a credential is readable in %s", name)
		}
	}
	// Only the member it was addressed to, at that generation, opens it.
	otherKey, _, _ := peerKeyCSR("another-member")
	if _, err = openForMember(otherKey, *wrapped, crossSiteJobsContext("cluster-src", "member-new", 5)); err == nil {
		t.Fatal("another member opened the sealed jobs")
	}
	if _, err = openForMember(keyPEM, *wrapped, crossSiteJobsContext("cluster-src", "member-new", 6)); err == nil {
		t.Fatal("the sealed jobs opened at another generation")
	}

	promoted := peerStore(t, "member-new", "cluster-src")
	replica := protocol.ClusterAuthorityReplica{ClusterID: "cluster-src", MemberHostID: "member-new", Generation: 5, CrossSiteWrapped: wrapped, CrossSiteSHA256: crossSiteReplicaSHA256(payload)}
	if err = restoreCrossSiteJobs(promoted, keyPEM, replica); err != nil {
		t.Fatal(err)
	}
	original, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	restored, err := loadCrossSiteOutgoing(promoted, crossSiteLabVM)
	if err != nil || restored == nil || restored.OperationID != "move-1" || restored.Accept.Control.Token != accept.Control.Token || restored.Stage != original.Stage || restored.Done {
		t.Fatalf("restored job = %+v, %v", restored, err)
	}
	// A finished job is replicated only as its receipt, and a replica without jobs restores nothing.
	if _, err = updateCrossSiteOutgoing(l.src, crossSiteLabVM, func(j *crossSiteOutgoing) { j.Done, j.Outcome = true, "failed" }); err != nil {
		t.Fatal(err)
	}
	if ended := crossSitePayload(t, l.src); len(ended.Jobs) != 0 || len(ended.Ended) != 1 || ended.Ended[0] != (crossSiteReceipt{VMID: crossSiteLabVM, OperationID: "move-1", Outcome: "failed", EndedAt: ended.Ended[0].EndedAt}) || ended.Ended[0].EndedAt.IsZero() {
		t.Fatalf("a finished job was sealed: %+v", ended)
	}
	if err = restoreCrossSiteJobs(promoted, keyPEM, protocol.ClusterAuthorityReplica{}); err != nil {
		t.Fatal(err)
	}
	// The wrap never changes the replica's content digest, which members compare.
	plain := protocol.ClusterAuthorityReplica{ClusterID: "cluster-src"}
	sealed := plain
	sealed.CrossSiteWrapped = wrapped
	a, _ := plain.ContentDigest()
	b, _ := sealed.ContentDigest()
	if a != b {
		t.Fatal("the sealed jobs changed the replica's content digest")
	}
}

// A VM owned by a member of a multi-host source cluster is prepared, stopped, exported, sent and
// released through the peer step route, with the master's replica gate in front of each change.
func TestCrossSiteMoveOfAVMOwnedByAMemberUsesThePeerStepRoute(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	l := newCrossSiteLabOn(t, "running", master, "member-1")
	accept := l.mustAccept("accept-1")
	if answer := l.sourceAnswer(); answer.HostID != "member-1" || !answer.Running || len(answer.Blockers) != 0 {
		t.Fatalf("source answer = %+v", answer)
	}
	l.migrate("move-1", accept)
	job := l.run(l.src, crossSiteEnded)
	if job.Outcome != "succeeded" || job.OwnerHostID != "member-1" {
		t.Fatalf("job = %+v", job)
	}
	if l.host.called("shutdown") != 1 || l.libvirt.state("member-1", crossSiteLabVM) != "absent" || l.libvirt.state("dst-1", crossSiteLabVM) != "running" {
		t.Fatalf("guest states: member %q destination %q", l.libvirt.state("member-1", crossSiteLabVM), l.libvirt.state("dst-1", crossSiteLabVM))
	}
	if _, ok := l.srcRecord(); ok {
		t.Fatal("the master still records a VM that moved to another cluster")
	}
	if sent := l.plane.sends[accept.TransferID]; len(sent.Files) != 2 || sent.Files[0].Source != "/srv/src/nex/vms/"+crossSiteLabFolder+"/disk-0.qcow2" {
		t.Fatalf("send job = %+v", sent)
	}
}

// A destination master change keeps the reservations: the new master answers the source's control
// calls with the same token, and a finished move's kept copy stays removable, credentials scrubbed.
func TestCrossSiteDestinationReservationsAndFinishedMovesSurviveAMasterChange(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	keyPEM, _, _ := peerKeyCSR("new-dst")
	signer, _ := parsePeerSigningKey(keyPEM, "key")
	payload, err := crossSiteReplicaPayload(l.dst)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := sealCrossSiteJobs(payload, "cluster-dst", "new-dst", 3, &signer.PublicKey)
	if err != nil || wrapped == nil {
		t.Fatalf("sealed = %v, %v", wrapped, err)
	}
	newDst := peerStore(t, "new-dst", "cluster-dst")
	if err = restoreCrossSiteJobs(newDst, keyPEM, protocol.ClusterAuthorityReplica{ClusterID: "cluster-dst", MemberHostID: "new-dst", Generation: 3, CrossSiteWrapped: wrapped, CrossSiteSHA256: crossSiteReplicaSHA256(payload)}); err != nil {
		t.Fatal(err)
	}
	in, found, _ := readCrossSiteIncoming(newDst, accept.TransferID)
	if !found || in.Stage != crossSiteReserved || in.TokenSHA256 != crossSiteTokenSHA256(accept.Control.Token) {
		t.Fatalf("restored reservation = %+v", in)
	}
	if strings.Contains(in.TokenSHA256, accept.Control.Token) {
		t.Fatal("a token is stored in the clear")
	}

	l.migrate("move-1", accept)
	l.run(l.src, crossSiteEnded)
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if job.Accept.Control.Token != "" || job.Accept.Receiver.Token != "" {
		t.Fatalf("an ended move keeps its credentials: %+v", job.Accept)
	}
	srcKey, _, _ := peerKeyCSR("new-src")
	srcSigner, _ := parsePeerSigningKey(srcKey, "key")
	payload, err = crossSiteReplicaPayload(l.src)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealCrossSiteJobs(payload, "cluster-src", "new-src", 4, &srcSigner.PublicKey)
	if err != nil || sealed == nil {
		t.Fatalf("a finished move with its copy kept was not replicated: %v %v", sealed, err)
	}
	newSrc := peerStore(t, "new-src", "cluster-src")
	if err = restoreCrossSiteJobs(newSrc, srcKey, protocol.ClusterAuthorityReplica{ClusterID: "cluster-src", MemberHostID: "new-src", Generation: 4, CrossSiteWrapped: sealed, CrossSiteSHA256: crossSiteReplicaSHA256(payload)}); err != nil {
		t.Fatal(err)
	}
	if restored, _ := loadCrossSiteOutgoing(newSrc, crossSiteLabVM); restored == nil || !restored.Done || restored.SourceCopy != "kept" || restored.Outcome != "succeeded" {
		t.Fatalf("restored finished move = %+v", restored)
	}
	// The journaled command is scrubbed too.
	accepted := accept
	cmd := l.command(protocol.CrossSiteKindMigrate, protocol.CrossSiteActionMigrate, "move-1", protocol.CrossSiteCommand{VMID: crossSiteLabVM, Accept: &accepted})
	scrubCrossSiteCommand(&cmd)
	if got := cmd.Cluster.CrossSite.Accept; got.Control.Token != "" || got.Receiver.Token != "" || accepted.Control.Token == "" {
		t.Fatalf("scrubbed command = %+v, original %+v", got, accepted)
	}
}

// After a commit may have been sent, a cancel unseals only on the destination's own answer that the
// transfer is cancelled; a 401 from a destination that lost its reservation keeps the VM sealed.
func TestCrossSiteCancelAfterAPossibleCommitNeedsTheDestinationsExplicitExclusion(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.dropCommitReply = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.CommitSent })
	l.dropCommitReply = false
	// The destination loses its reservation record altogether, as a master change without replication would.
	clusterCrossSiteMu.Lock()
	err := saveCrossSiteIncomingLocked(l.dst, crossSiteIncomingState{Transfers: map[string]crossSiteIncoming{}})
	clusterCrossSiteMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	l.cancel("cancel-1")
	results := l.tick(l.src)
	if results["move-1"].Status != "needs_attention" && results["cancel-1"].Status != "needs_attention" {
		t.Fatalf("results = %+v", results)
	}
	if record, ok := l.srcRecord(); !ok || record.PendingCrossSite == nil {
		t.Fatal("a 401 from the destination unsealed a VM it may own")
	}
}

func TestCrossSiteCommitRequiresADurableAcknowledgedGuard(t *testing.T) {
	for _, failure := range []string{"save", "replica"} {
		t.Run(failure, func(t *testing.T) {
			l := newCrossSiteLab(t, "stopped")
			l.plane.hold = true
			accept := l.mustAccept("accept-1")
			l.migrate("move-1", accept)
			job := l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying && j.Bytes > 0 })
			l.plane.hold = false
			record, _ := l.srcRecord()
			membership, _ := Membership(l.src)
			ctx := context.Background()
			if failure == "save" {
				path, _ := crossSiteOutgoingFile(l.src, job.VMID)
				previous := crossSiteWriteOutgoing
				t.Cleanup(func() { crossSiteWriteOutgoing = previous })
				crossSiteWriteOutgoing = func(target string, data []byte, mode os.FileMode) error {
					if target == path {
						return errors.New("injected job write failure")
					}
					return previous(target, data, mode)
				}
			} else {
				clusterReplicaMu.Lock()
				clusterReplicaPushing[l.src.dir] = true
				clusterReplicaMu.Unlock()
				t.Cleanup(func() {
					clusterReplicaMu.Lock()
					delete(clusterReplicaPushing, l.src.dir)
					clusterReplicaMu.Unlock()
				})
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
			}
			advanced, result := commitClusterCrossSite(ctx, l.src, membership, job, record.Spec)
			if advanced || result.Status != "needs_attention" {
				t.Fatalf("commit advanced without its guard: %v, %+v", advanced, result)
			}
			in, _, err := readCrossSiteIncoming(l.dst, accept.TransferID)
			if err != nil || in.Stage != crossSiteReserved || crossSiteRecorded(l.dst, in) {
				t.Fatalf("destination changed without an acknowledged guard: %+v, %v", in, err)
			}
		})
	}
}

func TestCrossSiteImportSettlesItsReceiptWithTheVMRecord(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
	vm := clusterStorageImportVM{spec: in.Spec, epoch: 1, migrationOutcome: &clusterVMMigrationOutcome{OperationID: in.TransferID, Status: "succeeded"}}
	if _, err := fenceClusterStorageImport(l.dst, in.TransferID, vm.spec, vm.epoch); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterStorageImportRecord(l.dst, in.TransferID, vm, nil, nil); err != nil {
		t.Fatal(err)
	}
	// A restart immediately after the import write must recognize it without fencing/importing again.
	if !crossSiteRecorded(l.dst, in) {
		t.Fatal("the import cleared its fence without recording this transfer's success receipt")
	}
	status, err := crossSiteCommit(context.Background(), l.dst, in, crossSiteCommitRequest{Version: protocol.CrossSiteTransferVersion}, l.term())
	if err != nil || !status.Committed {
		t.Fatalf("commit after an interrupted import = %+v, %v", status, err)
	}
}

func TestCrossSiteControlsRejectAnotherMovesOperation(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-current", l.mustAccept("accept-1"))
	job := l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	result := cancelClusterCrossSite(context.Background(), l.src, "cancel-stale", job.VMID, "move-earlier")
	if result.Status != "failed" || !strings.Contains(result.Error, "no longer matches") {
		t.Fatalf("stale cancel = %+v", result)
	}
	current, _ := loadCrossSiteOutgoing(l.src, job.VMID)
	if current.Cancel || current.Stage != job.Stage {
		t.Fatalf("a stale cancel changed the active move: %+v", current)
	}
	l.plane.hold = false
	l.run(l.src, crossSiteEnded)
	result = cleanupClusterCrossSite(context.Background(), l.src, "cleanup-stale", job.VMID, "move-earlier")
	if result.Status != "failed" || !strings.Contains(result.Error, "no longer matches") {
		t.Fatalf("stale cleanup = %+v", result)
	}
	current, _ = loadCrossSiteOutgoing(l.src, job.VMID)
	if current.SourceCopy != "kept" || len(l.host.removed) != 0 {
		t.Fatal("a stale cleanup removed another move's source copy")
	}
}

func TestCrossSiteRefusesAVMNameTheDestinationAlreadyUses(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	source := l.sourceAnswer()
	other := *clusterVMTestSpec(labVMB, "dst-1")
	other.ClusterID, other.Name = "cluster-dst", source.VM.Name
	writeClusterVMRecord(t, l.dst, clusterVMRecord{ClusterID: "cluster-dst", VMID: labVMB, HostID: "dst-1", State: "stopped", Epoch: 1, Spec: other})
	plan := l.plan(source, nil, nil)
	if len(plan.Blockers) == 0 || !strings.Contains(plan.Blockers[0], "already has a VM named Billing") {
		t.Fatalf("blockers = %v", plan.Blockers)
	}
}

func TestCrossSiteReservationOutlastsTheCopy(t *testing.T) {
	if crossSiteReservationFor(0) != crossSiteReservationTTL || crossSiteReservationFor(1<<50) != diskTransferMaxLifetime || crossSiteReservationFor(36<<30) <= crossSiteReservationTTL {
		t.Fatal("the reservation does not grow with the bytes up to the receiver's maximum lifetime")
	}
}

// The destination target host builds its reservation without the sender's paths. This goes through the
// real createDiskTransferReservation, with no fake data plane, so the receiver's own validation and
// target confinement are what the accept path meets.
func TestCrossSiteReserveStepPassesTheRealReceiverValidation(t *testing.T) {
	stubDiskTransferHost(t)
	s := testStore(t)
	root := t.TempDir()
	journal := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(journal, 0700); err != nil {
		t.Fatal(err)
	}
	writeManagedJournal(t, journal, "storage-1", protocol.Command{OperationID: "storage-1", Kind: "storage-register",
		Storage: &protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", Name: "Local", Path: root}})
	dir := filepath.Join(root, "nex/vms", crossSiteLabFolder)
	step := crossSiteStep{Step: "reserve", TransferID: "xs-0123456789ab", VMID: crossSiteLabVM, ExpiresAt: time.Now().Add(time.Hour),
		SourceFiles: []protocol.CrossSiteFile{
			{Index: 0, Kind: "disk", Disk: 0, Layer: 0, Format: "qcow2", Bytes: 4 << 20},
			{Index: 1, Kind: "disk", Disk: 0, Layer: 1, Format: "qcow2", Bytes: 4 << 20},
			{Index: 2, Kind: "nvram", Format: "raw"}, // sized only once the guest is stopped and exported
		},
		Targets: []protocol.CrossSiteFileTarget{
			{Index: 0, Target: filepath.Join(dir, "disk-0.qcow2"), BackingTarget: filepath.Join(dir, "disk-0.layer-1.qcow2"), Format: "qcow2"},
			{Index: 1, Target: filepath.Join(dir, "disk-0.layer-1.qcow2"), Format: "qcow2"},
		}}
	var reply crossSiteReply
	if err := crossSiteReserveStep(context.Background(), s, step, &reply); err != nil {
		t.Fatalf("the real receiver refused the reservation: %v", err)
	}
	if reply.Token == "" || len(reply.Targets) != 3 || !strings.HasPrefix(reply.Targets[2].Target, crossSiteStageDir(s, step.TransferID)) {
		t.Fatalf("reply = %+v", reply)
	}
	// The accept reserved only the two disk files; the data plane holds exactly those.
	if rec, err := loadDiskTransferReservation(s, step.TransferID); err != nil || len(rec.Reservation.Files) != 2 {
		t.Fatalf("accept reserved %+v, %v", rec.Reservation.Files, err)
	}
	// The late files step knows the NVRAM's final size and reserves the whole list, with a fresh token.
	step.SourceFiles[2].Bytes = 540
	var final crossSiteReply
	if err := crossSiteReserveStep(context.Background(), s, step, &final); err != nil {
		t.Fatalf("the real receiver refused the final reservation: %v", err)
	}
	if final.Token == "" || final.Token == reply.Token || len(final.Targets) != 3 || final.Targets[2].Size != 540 {
		t.Fatalf("final reply = %+v", final)
	}
	if rec, err := loadDiskTransferReservation(s, step.TransferID); err != nil || len(rec.Reservation.Files) != 3 {
		t.Fatalf("the files step reserved %+v, %v", rec.Reservation.Files, err)
	}
	// Only the leading files of a known size are reserved, and with none the data plane's size validation
	// still refuses: it is not weakened.
	step.TransferID = "xs-0123456789ad"
	step.SourceFiles[1].Bytes = 0
	if err := crossSiteReserveStep(context.Background(), s, step, &crossSiteReply{}); err != nil {
		t.Fatalf("a reservation of the known leading files: %v", err)
	}
	step.SourceFiles[1].Bytes = 4 << 20
	step.SourceFiles[0].Bytes = 0
	if err := crossSiteReserveStep(context.Background(), s, step, &crossSiteReply{}); err == nil {
		t.Fatal("a reservation with no file of a known size was accepted")
	}
	step.SourceFiles[0].Bytes = 4 << 20
	// A target outside the receiver's registered storage is still refused: confinement is unchanged.
	step.TransferID = "xs-0123456789ac"
	step.Targets[0].Target = "/etc/nex-escape.qcow2"
	step.Targets[0].BackingTarget = ""
	if err := crossSiteReserveStep(context.Background(), s, step, &crossSiteReply{}); err == nil {
		t.Fatal("a target outside the registered storage was reserved")
	}
}

// restoreCrossSiteIncoming adopts a replica on s that carries exactly these incoming records.
func restoreCrossSiteIncoming(t *testing.T, s *Store, incoming ...crossSiteIncoming) {
	t.Helper()
	restoreCrossSiteReplica(t, s, crossSiteReplicated{Incoming: incoming})
}

// restoreCrossSiteReplica adopts a replica on s that carries exactly this sealed state.
func restoreCrossSiteReplica(t *testing.T, s *Store, sealed crossSiteReplicated) {
	t.Helper()
	keyPEM, _, _ := peerKeyCSR("returning-dst")
	signer, _ := parsePeerSigningKey(keyPEM, "key")
	payload, err := json.Marshal(sealed)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := sealCrossSiteJobs(payload, "cluster-dst", "returning-dst", 7, &signer.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	replica := protocol.ClusterAuthorityReplica{ClusterID: "cluster-dst", MemberHostID: "returning-dst", Generation: 7, CrossSiteWrapped: wrapped, CrossSiteSHA256: crossSiteReplicaSHA256(payload)}
	if err = restoreCrossSiteJobs(s, keyPEM, replica); err != nil {
		t.Fatal(err)
	}
}

// incomingFile reads, and putIncomingFile puts back, a host's own incoming records: the copy a master
// keeps from its term while it is a member.
func incomingFile(t *testing.T, s *Store) []byte {
	t.Helper()
	b, err := os.ReadFile(crossSiteIncomingFile(s))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return b
}

func putIncomingFile(t *testing.T, s *Store, b []byte) {
	t.Helper()
	clusterCrossSiteMu.Lock()
	defer clusterCrossSiteMu.Unlock()
	if b == nil {
		if err := os.Remove(crossSiteIncomingFile(s)); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		return
	}
	if err := vmhost.AtomicWrite(crossSiteIncomingFile(s), b, 0600); err != nil {
		t.Fatal(err)
	}
}

// crossSitePayload is the sealed state s replicates now.
func crossSitePayload(t *testing.T, s *Store) crossSiteReplicated {
	t.Helper()
	raw, err := crossSiteReplicaPayload(s)
	var payload crossSiteReplicated
	if err == nil && raw != nil {
		err = json.Unmarshal(raw, &payload)
	}
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// otherTerm runs another master's term on the destination, from the replica from, and returns the
// replica that term leaves. The returning master's own records are put back afterwards; the target
// host and the VM records carry on, as they do across a master change.
func otherTerm(l *crossSiteLab, from crossSiteReplicated, run func()) crossSiteReplicated {
	l.t.Helper()
	own := incomingFile(l.t, l.dst)
	putIncomingFile(l.t, l.dst, nil)
	restoreCrossSiteReplica(l.t, l.dst, from)
	run()
	left := crossSitePayload(l.t, l.dst)
	putIncomingFile(l.t, l.dst, own)
	return left
}

// newUEFICrossSiteLab moves a stopped UEFI VM, whose variable store the destination installs.
func newUEFICrossSiteLab(t *testing.T) *crossSiteLab {
	l := newCrossSiteLab(t, "stopped")
	l.host.uefi = true
	spec := l.host.specs[crossSiteLabVM]
	spec.Boot = protocol.VMBoot{Firmware: "uefi", Machine: "q35"}
	l.host.specs[crossSiteLabVM] = spec
	record, _ := l.srcRecord()
	record.Spec = spec
	writeClusterVMRecord(t, l.src, record)
	return l
}

// A's unreplicated cancellation must never discard a transfer B renewed. If C prunes it,
// A skips discard while the VM receipt matches. After another move, discard owns no files.
func TestCrossSiteStaleCancellationNeverDiscardsAfterReturn(t *testing.T) {
	for _, sequence := range []string{"A-B-A", "A-B-C-A", "A-B-C-A, receipt replaced"} {
		t.Run(sequence, func(t *testing.T) {
			l := newUEFICrossSiteLab(t)
			accept := l.mustAccept("accept-1")
			lineage := crossSitePayload(t, l.dst)
			if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error { r.Stage = crossSiteCancelled; return nil }); err != nil {
				t.Fatal(err)
			}
			l.plane.hold = true
			later := otherTerm(l, lineage, func() {
				l.migrate("move-1", accept)
				l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
				if sequence != "A-B-A" {
					l.plane.hold = false
					if job := l.run(l.src, crossSiteEnded); job.Outcome != "succeeded" {
						t.Fatalf("move = %+v", job)
					}
				}
			})
			if sequence != "A-B-A" {
				// C settled and pruned the transfer.
				later.Incoming = nil
			}
			if sequence == "A-B-C-A, receipt replaced" {
				record, _ := l.dstRecord()
				record.LastMigration = &clusterVMMigrationOutcome{OperationID: "move-later", Status: "succeeded"}
				writeClusterVMRecord(t, l.dst, record)
			}
			restoreCrossSiteReplica(t, l.dst, later)
			ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
			if contains(l.plane.aborted, accept.TransferID) != (sequence == "A-B-C-A, receipt replaced") {
				t.Fatalf("aborted %v", l.plane.aborted)
			}
			if sequence == "A-B-A" {
				l.plane.hold = false
				if job := l.run(l.src, crossSiteEnded); job.Outcome != "succeeded" {
					t.Fatalf("move = %+v", job)
				}
			}
			in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
			if want := sequence != "A-B-A"; in.Abandoned != want || len(l.host.discarded) != 0 || len(l.host.firmware) == 0 || contains(l.plane.aborted, accept.TransferID) && sequence != "A-B-C-A, receipt replaced" {
				t.Fatalf("record %s abandoned %v, discarded %v, firmware %v, aborted %v", in.Stage, in.Abandoned, l.host.discarded, l.host.firmware, l.plane.aborted)
			}
			if sequence == "A-B-A" && in.Stage != crossSiteCommitted {
				t.Fatalf("record %s", in.Stage)
			}
		})
	}
}

// B's settled cancellation supersedes A's pending commit, so a retry starts a new transfer.
// If C prunes B's record, A leaves its abandoned commit for the operator.
func TestCrossSiteStaleCommittingNeverBlocksARetry(t *testing.T) {
	for _, sequence := range []string{"A-B-A", "A-B-C-A"} {
		t.Run(sequence, func(t *testing.T) {
			l := newCrossSiteLab(t, "stopped")
			accept := l.mustAccept("accept-1")
			lineage := crossSitePayload(t, l.dst)
			if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error { r.Stage = crossSiteCommitting; return nil }); err != nil {
				t.Fatal(err)
			}
			later := otherTerm(l, lineage, func() {
				var status crossSiteControlStatus
				if code, message, _ := crossSiteControl(context.Background(), &accept, "commit", crossSiteCommitRequest{Version: protocol.CrossSiteTransferVersion}, &status); code != http.StatusConflict {
					t.Fatalf("commit without the files = %d %q", code, message)
				}
				if code, message, _ := crossSiteControl(context.Background(), &accept, "cancel", nil, &status); code != http.StatusOK || status.Stage != crossSiteCancelled {
					t.Fatalf("cancel = %d %q %+v", code, message, status)
				}
			})
			if sequence == "A-B-C-A" {
				later.Incoming = nil
			}
			restoreCrossSiteReplica(t, l.dst, later)
			in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
			if sequence == "A-B-A" && (in.Stage != crossSiteCancelled || in.SettledAt.IsZero() || in.Abandoned) || sequence == "A-B-C-A" && (in.Stage != crossSiteCommitting || !in.Abandoned) {
				t.Fatalf("record after adoption: stage %s, settled %v, abandoned %v", in.Stage, in.SettledAt, in.Abandoned)
			}
			ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
			retry := l.mustAccept("accept-1")
			if retry.TransferID == accept.TransferID || len(l.plane.aborted) != 1 {
				t.Fatalf("the retry reserved %s (stale %s), aborted %v", retry.TransferID, accept.TransferID, l.plane.aborted)
			}
			if sequence == "A-B-C-A" {
				report := ClusterVMCrossSiteReport(l.dst)
				if i := slices.IndexFunc(report, func(r protocol.ClusterVMCrossSite) bool { return r.TransferID == accept.TransferID }); i < 0 || !report[i].NeedsAttention || !strings.Contains(report[i].Error, "lost track") {
					t.Fatalf("report = %+v", report)
				}
			}
		})
	}
}

// Even after the target forgets the ended transfer, A must abandon a reservation missing
// from the replica. The tick discards it once and the files step cannot reserve it again.
func TestCrossSiteAbandonedRecordNeverReservesAgain(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error {
		r.CreatedAt, r.ExpiresAt = time.Now().Add(-80*time.Hour), time.Now().Add(-56*time.Hour)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	delete(l.plane.reservations, accept.TransferID)
	reserved := len(l.plane.reserved)
	restoreCrossSiteIncoming(t, l.dst)
	in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
	if !in.Abandoned || in.Stage != crossSiteReserved {
		t.Fatalf("record after adoption: stage %s, abandoned %v", in.Stage, in.Abandoned)
	}
	var reply crossSiteFilesReply
	if code, message, err := crossSiteControl(context.Background(), &accept, "files", crossSiteFilesRequest{Files: in.SourceFiles}, &reply); err != nil || code != http.StatusGone || !strings.Contains(message, "lost track") {
		t.Fatalf("files = %d %q %v", code, message, err)
	}
	ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
	ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
	in, _, _ = readCrossSiteIncoming(l.dst, accept.TransferID)
	if len(l.plane.reserved) != reserved || !slices.Equal(l.plane.aborted, []string{accept.TransferID}) || len(l.plane.reservations) != 0 || in.SettledAt.IsZero() || in.Stage != crossSiteCancelled {
		t.Fatalf("reserves %d (were %d), aborted %v, reservations %v, record %s settled %v", len(l.plane.reserved), reserved, l.plane.aborted, l.plane.reservations, in.Stage, in.SettledAt)
	}
}

// A push can succeed while skipping a silent member that later promotes from an older
// replica, so a reservation only A's term knew is live on its target. After A activates on the
// lineage's replica the record is abandoned and its discard removes the reservation.
func TestCrossSiteForkedReservationIsDiscardedAfterActivation(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	restoreCrossSiteIncoming(t, l.dst)
	ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
	in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
	if !in.Abandoned || in.SettledAt.IsZero() || !contains(l.plane.aborted, accept.TransferID) || len(l.plane.reservations) != 0 {
		t.Fatalf("abandoned %v, settled %v, aborted %v, reservations %v", in.Abandoned, in.SettledAt, l.plane.aborted, l.plane.reservations)
	}
}

// The replica wins regardless of timestamps. Refuse unfinished local jobs missing from it.
// Mark committing jobs commit_sent because the last master may have sent an unreplicated commit.
func TestCrossSiteAdoptionTakesTheReplicasOutgoingJob(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	local := l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	adopted := *local
	adopted.Stage, adopted.CommitSent, adopted.UpdatedAt = protocol.CrossSiteStageCommitting, false, local.UpdatedAt.Add(-time.Hour)
	const other = "44444444-4444-4444-8444-444444444444"
	stray := *local
	stray.VMID, stray.OperationID = other, "move-stray"
	if err := saveCrossSiteOutgoing(l.src, &stray); err != nil {
		t.Fatal(err)
	}
	restoreCrossSiteReplica(t, l.src, crossSiteReplicated{Jobs: []*crossSiteOutgoing{&adopted}})
	if job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM); job == nil || job.Stage != protocol.CrossSiteStageCommitting || !job.CommitSent {
		t.Fatalf("adopted job = %+v", job)
	}
	calls := len(l.host.calls)
	result := driveClusterCrossSite(context.Background(), l.src, other, "move-stray")
	job, _ := loadCrossSiteOutgoing(l.src, other)
	if job == nil || !job.Refused || !job.CommitSent || !job.NeedsAttention || job.Stage != protocol.CrossSiteStageCopying || result.Status != "needs_attention" || len(l.host.calls) != calls {
		t.Fatalf("local-only job = %+v, result %+v, calls %d (were %d)", job, result, len(l.host.calls), calls)
	}
}

// A replica whose sealed state does not match its signed digest replaces nothing.
func TestCrossSiteAdoptionRefusesAReplicaWithoutItsSealedState(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	replica := protocol.ClusterAuthorityReplica{ClusterID: "cluster-dst", MemberHostID: "returning-dst", Generation: 7, CrossSiteSHA256: strings.Repeat("a", 64)}
	if err := restoreCrossSiteJobs(l.dst, "", replica); err == nil {
		t.Fatal("a replica missing its sealed state was adopted")
	}
	if _, found, _ := readCrossSiteIncoming(l.dst, accept.TransferID); !found {
		t.Fatal("a refused adoption dropped this host's records")
	}
}

// replicaFits reports whether s's authority replica, as built now, fits every member's body.
func replicaFits(t *testing.T, s *Store) bool {
	t.Helper()
	captured, _, err := captureClusterAuthorityReplica(s)
	if err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	return err == nil && clusterAuthorityReplicaFitsWith(s, captured.ClusterAuthorityReplica, peer.CAKeyPEM, captured.crossSite) == nil
}

// unsealCrossSite drops the lab VM's job and seal, as if its move had never been started.
func unsealCrossSite(t *testing.T, l *crossSiteLab) {
	t.Helper()
	if err := removeCrossSiteOutgoing(l.src, crossSiteLabVM); err != nil {
		t.Fatal(err)
	}
	record, _ := l.srcRecord()
	record.PendingCrossSite = nil
	writeClusterVMRecord(t, l.src, record)
}

// When B hands back to A, cancellation receipts settle A's stale moves.
// Otherwise their routing reservations could overflow the replica alongside B's moves.
func TestCrossSiteHandbackSettlesMovesCancelledElsewhere(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	addReadyMember(t, l.src, "src-2")
	if result := l.migrate("move-1", l.mustAccept("accept-1")); result.Status != "running" {
		t.Fatalf("seal = %+v", result)
	}
	template, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	job := func(s *Store, vmID, operationID string) {
		t.Helper()
		copied := *template
		copied.VMID, copied.OperationID = vmID, operationID
		if err := saveCrossSiteOutgoing(s, &copied); err != nil {
			t.Fatal(err)
		}
	}
	stale := map[string]string{crossSiteLabVM: "move-1"}
	for i, vmID := range []string{"44444444-4444-4444-8444-444444444441", "44444444-4444-4444-8444-444444444442", "44444444-4444-4444-8444-444444444443"} {
		stale[vmID] = "move-a" + string(rune('1'+i))
		job(l.src, vmID, stale[vmID])
	}
	handedOff := crossSitePayload(t, l.src)
	// B's term: it adopts A's moves, cancels them and starts three of its own.
	b := peerStore(t, "src-b", "cluster-src")
	restoreCrossSiteReplica(t, b, handedOff)
	for vmID := range stale {
		if _, err := updateCrossSiteOutgoing(b, vmID, func(j *crossSiteOutgoing) { j.Done, j.Outcome = true, "failed" }); err != nil {
			t.Fatal(err)
		}
	}
	for i, vmID := range []string{"66666666-6666-4666-8666-666666666661", "66666666-6666-4666-8666-666666666662", "66666666-6666-4666-8666-666666666663"} {
		job(b, vmID, "move-b"+string(rune('1'+i)))
	}
	restoreCrossSiteReplica(t, l.src, crossSitePayload(t, b))
	for vmID, operationID := range stale {
		got, _ := loadCrossSiteOutgoing(l.src, vmID)
		if got == nil || got.OperationID != operationID || !got.Done || got.Outcome != "failed" || got.Refused || got.NeedsAttention {
			t.Fatalf("A's copy of %s after the handback = %+v", vmID, got)
		}
	}
	if payload := crossSitePayload(t, l.src); len(payload.Jobs) != 3 || len(payload.Ended) != len(stale) {
		t.Fatalf("A's replica after the handback: %d jobs, %d receipts", len(payload.Jobs), len(payload.Ended))
	}
	if !replicaFits(t, l.src) {
		t.Fatal("A's replica does not fit after the handback")
	}
}

// Every member receives the cross-site state the signed digest names, even when the live state
// changes between the capture and the addressing of each recipient.
func TestClusterAuthorityPushCapturesCrossSiteBeforeAddressing(t *testing.T) {
	for _, initial := range []string{"pending", "missing", "empty", "lost-reply"} {
		t.Run(initial, func(t *testing.T) {
			lab := promotionLab(t, 2)
			master := lab.host("master-1")
			job := &crossSiteOutgoing{VMID: crossSiteLabVM, OperationID: "move-captured", Done: initial == "empty"}
			job.Accept.Control.Token = "captured-credential"
			if initial != "missing" {
				if err := saveCrossSiteOutgoing(master, job); err != nil {
					t.Fatal(err)
				}
			}
			captured, err := crossSiteReplicaPayload(master)
			if err != nil {
				t.Fatal(err)
			}
			if initial == "lost-reply" {
				lab.drop("member-1", "POST:"+clusterReplicaPath)
			}
			var mu sync.Mutex
			var envelopes []protocol.ClusterAuthorityReplica
			mutations := 0
			lab.intercept.Store(func(hostID string, request *http.Request) {
				if hostID == "master-1" || request.URL.Path != clusterReplicaPath {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				if request.Method == http.MethodGet && mutations == 0 || request.Method == http.MethodPost && mutations == 1 {
					mutations++
					job.Done = false
					job.Accept.Control.Token = "changed-before-addressing"
					if mutations == 2 {
						job.Accept.Control.Token = "changed-between-recipients"
					}
					if err := saveCrossSiteOutgoing(master, job); err != nil {
						t.Error(err)
					}
				}
				if request.Method == http.MethodPost {
					body, err := io.ReadAll(request.Body)
					if err != nil {
						t.Error(err)
						return
					}
					request.Body = io.NopCloser(bytes.NewReader(body))
					var replica protocol.ClusterAuthorityReplica
					if err := json.Unmarshal(body, &replica); err != nil {
						t.Error(err)
						return
					}
					envelopes = append(envelopes, replica)
				}
			})
			if err := PushClusterAuthorityReplicas(context.Background(), master, 5*time.Second); err == nil {
				t.Fatal("a changed live authority was reported settled")
			}
			mu.Lock()
			defer mu.Unlock()
			if mutations != 2 || len(envelopes) != 2 {
				t.Fatalf("mutations=%d envelopes=%d; did not exercise both recipients", mutations, len(envelopes))
			}
			for _, replica := range envelopes {
				peer, err := loadClusterPeer(lab.host(replica.MemberHostID))
				if err != nil {
					t.Fatal(err)
				}
				var plaintext []byte
				if replica.CrossSiteWrapped != nil {
					plaintext, err = openForMember(peer.KeyPEM, *replica.CrossSiteWrapped, crossSiteJobsContext(replica.ClusterID, replica.MemberHostID, replica.Generation))
					if err != nil {
						t.Fatal(err)
					}
				}
				digest := ""
				if len(plaintext) != 0 {
					sum := sha256.Sum256(plaintext)
					digest = hex.EncodeToString(sum[:])
				}
				if !bytes.Equal(plaintext, captured) || digest != replica.CrossSiteSHA256 {
					t.Errorf("%s: addressed plaintext differs from capture or signed digest: captured=%x opened=%x signed=%s", replica.MemberHostID, sha256.Sum256(captured), sha256.Sum256(plaintext), replica.CrossSiteSHA256)
				}
			}
		})
	}
}

// Sizing checks the bytes the signed digest names, so cross-site state that moved on since the
// replica was built is refused rather than measured.
func TestClusterAuthoritySizingRejectsChangedCrossSiteCapture(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	job := &crossSiteOutgoing{VMID: crossSiteLabVM, OperationID: "move-sizing"}
	if err := saveCrossSiteOutgoing(master, job); err != nil {
		t.Fatal(err)
	}
	replica, _, err := buildClusterAuthorityReplica(master)
	if err != nil {
		t.Fatal(err)
	}
	if err := clusterAuthorityReplicaFitsAddressedBodies(master, replica, ""); err != nil {
		t.Fatal(err)
	}
	job.Accept.Control.Token = "changed-after-sizing-build"
	if err := saveCrossSiteOutgoing(master, job); err != nil {
		t.Fatal(err)
	}
	err = clusterAuthorityReplicaFitsAddressedBodies(master, replica, "")
	if !errors.Is(err, errClusterAuthorityCaptureChanged) {
		t.Fatalf("sizing of live cross-site bytes different from the signed digest = %v", err)
	}
	// A changed capture stays retryable; only a size verdict is the permanent "full".
	if got := clusterVMReplicaSizingError(err); !errors.Is(got, errClusterAuthorityCaptureChanged) || errors.Is(got, errClusterVMReplicaFull) {
		t.Fatalf("a changed capture was reported as %v", got)
	}
	if got := clusterVMReplicaSizingError(errors.New("replica exceeds the peer body limit")); !errors.Is(got, errClusterVMReplicaFull) {
		t.Fatalf("a size refusal was reported as %v", got)
	}
}

// Only the target can confirm discard. A missing or silent target leaves cancellation at 503
// while no refusal is recorded. Expiry must retain a refusal due to an import.
func TestCrossSiteCancelConfirmsOnlyOnTheTargetsDiscard(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	id := accept.TransferID
	var status crossSiteControlStatus
	abort := crossSiteAbortTransfer
	crossSiteAbortTransfer = func(context.Context, *Store, string) error { return errCrossSiteHostUnreachable }
	code, message, err := crossSiteControl(context.Background(), &accept, "cancel", nil, &status)
	crossSiteAbortTransfer = abort
	if err != nil || code != http.StatusServiceUnavailable {
		t.Fatalf("cancel while the target does not answer = %d %q %v", code, message, err)
	}
	if _, err = updateCrossSiteIncoming(l.dst, id, func(r *crossSiteIncoming) error { r.TargetHostID = "dst-gone"; return nil }); err != nil {
		t.Fatal(err)
	}
	if code, message, err = crossSiteControl(context.Background(), &accept, "cancel", nil, &status); err != nil || code != http.StatusServiceUnavailable || !strings.Contains(message, "no longer a member") {
		t.Fatalf("cancel once the target left the cluster = %d %q %v", code, message, err)
	}
	if in, _, _ := readCrossSiteIncoming(l.dst, id); !in.SettledAt.IsZero() || l.plane.ended(id) {
		t.Fatalf("the cancellation settled without a discard: %+v", in)
	}

	// Expiry: the target refuses for an import, and the record keeps the refusal.
	l = newCrossSiteLab(t, "stopped")
	expiring := l.mustAccept("accept-2")
	if err = l.plane.markImport(l.dst, expiring.TransferID, "attempt-1", true); err != nil {
		t.Fatal(err)
	}
	l.plane.mu.Lock()
	r := l.plane.reservations[expiring.TransferID]
	r.expires = time.Now().Add(-time.Minute)
	l.plane.reservations[expiring.TransferID] = r
	l.plane.mu.Unlock()
	if _, err = updateCrossSiteIncoming(l.dst, expiring.TransferID, func(r *crossSiteIncoming) error { r.ExpiresAt = time.Now().Add(-time.Minute); return nil }); err != nil {
		t.Fatal(err)
	}
	crossSiteExpire(context.Background(), l.dst, expiring.TransferID)
	replicated := slices.ContainsFunc(crossSitePayload(t, l.dst).Incoming, func(r crossSiteIncoming) bool { return r.TransferID == expiring.TransferID && r.ImportRefused })
	if in, _, _ := readCrossSiteIncoming(l.dst, expiring.TransferID); !in.ImportRefused || !in.SettledAt.IsZero() || !replicated {
		t.Fatalf("record after the refused expiry = %+v", in)
	}
}

// Replicate the attempt ID before the target marks it. A successor must finish undoing that
// same attempt before dropping the fence and retrying the import under a new ID.
func TestCrossSiteRetriedCommitResumesTheImportAttempt(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	id := accept.TransferID
	mark := crossSiteMarkImport
	var marks, undos atomic.Int32
	crossSiteMarkImport = func(s *Store, transfer, attempt string, begun bool) error {
		switch {
		case begun && marks.Add(1) == 1:
			// The target marks the first attempt and its answer is lost.
			_ = mark(s, transfer, attempt, true)
			return errCrossSiteHostUnreachable
		case begun:
			return errDiskTransferUnknown
		case undos.Add(1) == 1:
			return errCrossSiteHostUnreachable
		}
		return mark(s, transfer, attempt, begun)
	}
	t.Cleanup(func() { crossSiteMarkImport = mark })
	l.migrate("move-1", accept)
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.CommitSent })
	in, _, _ := readCrossSiteIncoming(l.dst, id)
	l.plane.mu.Lock()
	marked := l.plane.importing[id]
	l.plane.mu.Unlock()
	if in.Stage != crossSiteCommitting || in.ImportAttempt == "" || in.ImportAttempt != marked || crossSitePayload(t, l.dst).Incoming[0].ImportAttempt != marked {
		t.Fatalf("record %s attempt %q, marked %q", in.Stage, in.ImportAttempt, marked)
	}
	// A successor adopts the replica and takes the source's next commit.
	restoreCrossSiteReplica(t, l.dst, crossSitePayload(t, l.dst))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Refused || j.NeedsAttention })
	in, _, _ = readCrossSiteIncoming(l.dst, id)
	if begun, _ := crossSiteImportBegun(l.dst, in); l.plane.imported(id) || begun || in.Stage != crossSiteReserved {
		t.Fatalf("after the resumed undo: marked %v, fenced %v, stage %s", l.plane.imported(id), begun, in.Stage)
	}
}

// If the caller gives up while waiting for the VM lock, the accept must save nothing.
func TestCrossSiteAdmissionWaitEndsWithItsCaller(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
	fresh := in
	fresh.RequestID, fresh.VMID = "accept-other", "44444444-4444-4444-8444-444444444444"
	ctx, cancel := context.WithCancel(context.Background())
	term := l.term()
	clusterVMMu.Lock()
	admitted := make(chan error, 1)
	go func() { _, err := crossSiteAdmit(ctx, l.dst, &fresh, term); admitted <- err }()
	cancel()
	clusterVMMu.Unlock()
	if err := <-admitted; !errors.Is(err, context.Canceled) {
		t.Fatalf("admission after the caller gave up = %v", err)
	}
	clusterCrossSiteMu.Lock()
	state, _ := loadCrossSiteIncomingLocked(l.dst)
	clusterCrossSiteMu.Unlock()
	if len(state.Transfers) != 1 {
		t.Fatalf("records = %d", len(state.Transfers))
	}
}

// addReadyMember adds a ready member that takes no pushes, which gives the replica a body to size.
func addReadyMember(t *testing.T, s *Store, hostID string) {
	t.Helper()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err == nil {
		membership := &peer.Membership
		membership.Members = append(membership.Members, protocol.ClusterMember{HostID: hostID, CertificateSHA256: strings.Repeat("b", 64),
			Generation: membership.Generation, Status: "ready", ObservedAt: time.Now().UTC(), PeerOrigin: "https://127.0.0.1:1"})
		err = saveClusterPeer(s, peer)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// incomingFits reports whether s's authority replica fits with record in place of any record of its
// transfer, sized as crossSiteSave sizes a write.
func incomingFits(t *testing.T, s *Store, record crossSiteIncoming) bool {
	t.Helper()
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	base, caKeyPEM, err := crossSiteReplicaBase(s)
	if err != nil {
		t.Fatal(err)
	}
	clusterCrossSiteMu.Lock()
	state, err := loadCrossSiteIncomingLocked(s)
	var payload []byte
	if err == nil {
		state.Transfers[record.TransferID] = record
		payload, err = crossSiteReplicaPayloadLocked(s, nil, &state)
	}
	clusterCrossSiteMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	base.CrossSiteSHA256 = crossSiteReplicaSHA256(payload)
	return clusterAuthorityReplicaFitsWith(s, *base, caKeyPEM, payload) == nil
}

// replicaFiller sizes s's replica with a settled record of n filler bytes (fill), and finds the most
// filler with which record still has room (largest).
func replicaFiller(t *testing.T, s *Store) (fill func(n int), largest func(record crossSiteIncoming) int) {
	// One fixed time: a fresh one each fill would change the record's length by its trimmed zeros.
	settled := time.Now().UTC()
	fill = func(n int) {
		t.Helper()
		clusterCrossSiteMu.Lock()
		defer clusterCrossSiteMu.Unlock()
		state, err := loadCrossSiteIncomingLocked(s)
		if err == nil {
			state.Transfers["xs-full"] = crossSiteIncoming{TransferID: "xs-full", VMID: "44444444-4444-4444-8444-444444444444", Stage: crossSiteCancelled, SettledAt: settled,
				StorageMap: map[string]string{"filler": strings.Repeat("a", n)}}
			err = saveCrossSiteIncomingLocked(s, state)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	largest = func(record crossSiteIncoming) int {
		low, high := 0, protocol.ClusterReplicaLimit
		for low < high {
			mid := (low + high + 1) / 2
			fill(mid)
			if incomingFits(t, s, record) {
				low = mid
			} else {
				high = mid - 1
			}
		}
		return low
	}
	return fill, largest
}

// If the probed master answers as a member without naming a successor, restart the
// search with the refreshed member list in the same call.
func TestCrossSiteHandoverSearchesTheRefreshedMembers(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	var asked atomic.Int32
	former := pinnedListener(t, "dst-a", func(w http.ResponseWriter, r *http.Request) {
		if asked.Add(1) == 1 {
			ClusterPeerHandler(l.dst).ServeHTTP(w, r)
			return
		}
		writeCrossSiteAnswer(w, http.StatusServiceUnavailable, crossSiteRefusalBody{Error: crossSiteNotMasterText})
	})
	accept.Control.Origin, accept.Control.PinSHA256 = former.Origin, former.PinSHA256
	accept.Members = []protocol.CrossSiteMember{former}
	var status crossSiteControlStatus
	if code, message, err := crossSiteControl(context.Background(), &accept, "cancel", nil, &status); err != nil || code != http.StatusOK || status.Stage != crossSiteCancelled {
		t.Fatalf("cancel = %d %q %v", code, message, err)
	}
	if accept.Control.Origin != l.dstURL {
		t.Fatalf("control = %+v", accept.Control)
	}
}

// Release per-VM accept slots and per-transfer fallback cursors when their work ends.
func TestCrossSiteMemoryOfEndedWorkIsReleased(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	release, err := crossSiteAcceptLock(context.Background(), crossSiteLabVM)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	_, waitErr := crossSiteAcceptLock(ctx, crossSiteLabVM)
	cancel()
	release()
	accept := l.mustAccept("accept-1")
	crossSiteAccepting.Lock()
	slots := len(crossSiteAccepting.slots)
	crossSiteAccepting.Unlock()
	if waitErr == nil || slots != 0 {
		t.Fatalf("waiter admitted %v, slots kept %d", waitErr == nil, slots)
	}
	crossSiteSearchOrder(&protocol.CrossSiteAccept{TransferID: accept.TransferID, Members: []protocol.CrossSiteMember{{}, {}}})
	l.migrate("move-1", accept)
	l.run(l.src, crossSiteEnded)
	if _, kept := crossSiteFallback.Load(accept.TransferID); kept {
		t.Fatal("the fallback cursor outlived the move")
	}
}

// Once armed, abandonOnPlan simulates a master change during the next plan step.
type abandonOnPlan struct {
	*fakeCrossSiteHost
	armed  *atomic.Bool
	onPlan func()
}

func (h abandonOnPlan) targetStorage(ctx context.Context, s *Store) ([]vmhost.MigrationStorage, error) {
	if h.armed.CompareAndSwap(true, false) {
		h.onPlan()
	}
	return h.fakeCrossSiteHost.targetStorage(ctx, s)
}

// Recheck admission after reading target storage so an abandoned commit cannot
// install firmware copies for snapshot points.
func TestCrossSiteCommitRechecksBeforeInstallingSnapshotCopies(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	dir := "/srv/src/nex/vms/" + crossSiteLabFolder
	nvramCopy, tpmCopy := dir+"/snapshot-point-1-nvram", dir+"/snapshot-point-1-swtpm"
	l.host.extras = []vmhost.MigrationExtra{{Path: nvramCopy, Bytes: 540}, {Path: tpmCopy, Bytes: 4096, Tree: true}}
	crossSiteUEFITPMVM(t, l, []vmhost.SnapshotHistoryFile{
		{Path: nvramCopy, Kind: "nvram", Point: "point-1", Source: "/old/host/nvram"},
		{Path: tpmCopy, Kind: "tpm", Tree: true, Point: "point-1", Source: "/old/host/swtpm"},
	})
	accept := l.mustAccept("accept-1")
	armed := &atomic.Bool{}
	crossSiteNative = abandonOnPlan{fakeCrossSiteHost: l.host, armed: armed, onPlan: func() { restoreCrossSiteIncoming(t, l.dst) }}
	armed.Store(true)
	l.migrate("move-1", accept)
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Refused || j.NeedsAttention })
	if armed.Load() || len(l.host.snapshotInstalls) != 0 {
		t.Fatalf("plan step reached %v, copies built %v", !armed.Load(), l.host.snapshotInstalls)
	}
}

// A missing reservation must report gone even when storage records are unavailable.
// The master treats a storage error as temporary.
func TestDiskTransferRenewalOfAMissingReservationIsGoneWithoutStorage(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	files := []diskTransferFile{{Index: 0, Source: "/s/a", Target: l.target("t1-a.img"), Size: 10, Format: "raw"}}
	if err := os.RemoveAll(filepath.Join(l.receiver.dir, vmhost.JournalDir)); err != nil {
		t.Fatal(err)
	}
	if _, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "t1", Files: files, ExpiresAt: diskTransferNow().Add(time.Hour)}); err == nil || errors.Is(err, errDiskTransferGone) {
		t.Fatalf("a first reservation without storage records = %v", err)
	}
	renew := diskTransferReservation{TransferID: "t1", Files: files, ExpiresAt: diskTransferNow().Add(time.Hour), Renew: true}
	if _, err := createDiskTransferReservation(l.receiver, renew); !errors.Is(err, errDiskTransferGone) {
		t.Fatalf("renewal of a missing reservation without storage records = %v", err)
	}
}

// A master change freezes refusal and routing writes even if the term still matches.
func TestCrossSiteSameMoveSaveNeedsWritableAuthority(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	job := *l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	membership, err := Membership(l.src)
	if err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(l.src)
	if err == nil {
		peer.Transfer = &clusterTransferRecord{Frozen: true}
		err = saveClusterPeer(l.src, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if crossSiteUpdateSameMove(l.src, &job, membership.Generation, func(j *crossSiteOutgoing) { j.Refused = true }) == nil {
		t.Fatal("a refusal was saved while the authority was frozen")
	}
}

// If the destination loses the transfer, retry abort until the owner acknowledges it.
func TestCrossSiteSenderAbortIsRetriedUntilAcknowledged(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	setAgentSeam(t, &crossSiteMembersEvery, 0)
	restoreCrossSiteIncoming(t, l.dst)
	abort := crossSiteAbortTransfer
	var failed atomic.Bool
	crossSiteAbortTransfer = func(ctx context.Context, s *Store, id string) error {
		if s == l.src && failed.CompareAndSwap(false, true) {
			return errors.New("the host restarted")
		}
		return abort(ctx, s, id)
	}
	t.Cleanup(func() { crossSiteAbortTransfer = abort })
	l.tick(l.src)
	if job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM); !job.Refused || !job.AbortSend {
		t.Fatalf("after the failed abort: %+v", job)
	}
	l.tick(l.src)
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if job.AbortSend || !contains(l.plane.aborted, job.Accept.TransferID) {
		t.Fatalf("after the retried abort: pending %v, aborted %v", job.AbortSend, l.plane.aborted)
	}
}

// Write-time replica sizing.

// outgoingFits reports whether s's authority replica fits with job in place of its VM's job, sized as
// crossSiteSave sizes a write.
func outgoingFits(t *testing.T, s *Store, job crossSiteOutgoing) bool {
	t.Helper()
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	base, caKeyPEM, err := crossSiteReplicaBase(s)
	if err != nil {
		t.Fatal(err)
	}
	clusterCrossSiteMu.Lock()
	payload, err := crossSiteReplicaPayloadLocked(s, &job, nil)
	clusterCrossSiteMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	base.CrossSiteSHA256 = crossSiteReplicaSHA256(payload)
	return clusterAuthorityReplicaFitsWith(s, *base, caKeyPEM, payload) == nil
}

// addSizedMember adds a ready member that the replica is sized for but that no move waits for: the
// operator confirmed it powered off.
func addSizedMember(t *testing.T, s *Store, hostID string) {
	t.Helper()
	addReadyMember(t, s, hostID)
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err == nil {
		if state.PoweredOff == nil {
			state.PoweredOff = map[string]time.Time{}
		}
		state.PoweredOff[hostID] = time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
		err = saveClusterVMs(s, state)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// fillToEdge fills s's replica with the most filler with which it still fits as it is.
func fillToEdge(t *testing.T, s *Store) {
	t.Helper()
	fill, _ := replicaFiller(t, s)
	low, high := 0, protocol.ClusterReplicaLimit
	for low < high {
		middle := (low + high + 1) / 2
		if fill(middle); replicaFits(t, s) {
			low = middle
		} else {
			high = middle - 1
		}
	}
	fill(low)
}

// A full replica can block export after the guest stops. Cancellation must still fit
// so the VM can be unsealed. It only shrinks the job and VM record.
func TestCrossSiteCancelAtTheReplicaLimitSucceeds(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	addSizedMember(t, l.src, "src-2")
	if result := l.migrate("move-1", l.mustAccept("accept-1")); result.Status != "running" {
		t.Fatalf("seal = %+v", result)
	}
	fillToEdge(t, l.src)
	// Nothing the export adds fits, the words of the attention included, so only the result says so.
	for range 40 {
		if l.tick(l.src); l.results["move-1"].Status == "needs_attention" {
			break
		}
	}
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if job.Layout != nil || l.host.called("shutdown") == 0 || !strings.Contains(l.results["move-1"].Error, "could not be recorded") {
		t.Fatalf("the export at the limit: layout %v, shutdowns %d, result %+v", job.Layout != nil, l.host.called("shutdown"), l.results["move-1"])
	}
	if result := l.cancel("cancel-1"); result.Status == "failed" {
		t.Fatalf("the cancel at the limit = %+v", result)
	}
	job = l.run(l.src, crossSiteEnded)
	record, _ := l.srcRecord()
	if job.Outcome != "failed" || record.PendingCrossSite != nil || l.results["cancel-1"].Status != "succeeded" {
		t.Fatalf("the cancelled move: %+v, seal %+v, cancel %+v", job, record.PendingCrossSite, l.results["cancel-1"])
	}
	if !replicaFits(t, l.src) {
		t.Fatal("the replica no longer fits")
	}
}

// If the refreshed member list won't fit, keep the existing list and save the verified master.
func TestCrossSiteRoutingRefreshKeepsTheMasterLocator(t *testing.T) {
	f := newFollowLab(t, "stopped")
	f.start()
	f.demote(f.b)
	addReadyMember(t, f.src, "src-2")
	if _, err := updateCrossSiteOutgoing(f.src, crossSiteLabVM, func(j *crossSiteOutgoing) { j.Accept.Members = nil }); err != nil {
		t.Fatal(err)
	}
	located := *f.job()
	located.Accept.Control.Origin, located.Accept.Control.PinSHA256 = f.b.Origin, f.b.PinSHA256
	fill, _ := replicaFiller(t, f.src)
	low, high := 0, protocol.ClusterReplicaLimit
	for low < high {
		middle := (low + high + 1) / 2
		if fill(middle); outgoingFits(t, f.src, located) {
			low = middle
		} else {
			high = middle - 1
		}
	}
	// A little room is left for the save time, whose length varies; the members need far more.
	fill(low - 32)
	listed := located
	listed.Accept.Members = []protocol.CrossSiteMember{{HostID: "dst-1", Origin: f.dstURL, PinSHA256: located.Accept.Control.PinSHA256}}
	if outgoingFits(t, f.src, listed) {
		t.Fatal("the member list still fits")
	}
	var status crossSiteControlStatus
	_, _, _ = crossSiteAsk(context.Background(), f.src, f.job(), "status", nil, &status)
	if job := f.job(); job.Accept.Control.Origin != f.b.Origin || len(job.Accept.Members) != 0 || len(status.Members) == 0 {
		t.Fatalf("the refresh with no room for members: control %+v, members %+v, answered %d", job.Accept.Control, job.Accept.Members, len(status.Members))
	}
	if !replicaFits(t, f.src) {
		t.Fatal("the replica no longer fits after the refresh")
	}
}

// Keep receipts separate from the VM's current job so a successor can pass on an earlier
// move's receipt and a returning master can settle that move.
func TestCrossSiteReceiptsSurviveASecondMoveOfTheVM(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	if result := l.migrate("move-1", l.mustAccept("accept-1")); result.Status != "running" {
		t.Fatalf("seal = %+v", result)
	}
	stale, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if result := l.cancel("cancel-1"); result.Status == "failed" {
		t.Fatalf("cancel = %+v", result)
	}
	l.run(l.src, crossSiteEnded)
	if result := l.migrate("move-2", l.mustAccept("accept-2")); result.Status != "running" {
		t.Fatalf("the second move = %+v", result)
	}
	hasReceipt := func(payload crossSiteReplicated) bool {
		for _, receipt := range payload.Ended {
			if receipt.VMID == crossSiteLabVM && receipt.OperationID == "move-1" && receipt.Outcome == "failed" {
				return true
			}
		}
		return false
	}
	handedOff := crossSitePayload(t, l.src)
	if len(handedOff.Jobs) != 1 || handedOff.Jobs[0].OperationID != "move-2" || !hasReceipt(handedOff) {
		t.Fatalf("the second move replaced the first one's receipt: %+v", handedOff)
	}
	// A successor that holds the second move's job keeps the first one's receipt and passes it on.
	b := peerStore(t, "src-b", "cluster-src")
	restoreCrossSiteReplica(t, b, handedOff)
	if !hasReceipt(crossSitePayload(t, b)) {
		t.Fatal("adoption dropped the receipt of a VM that holds another job")
	}
	// A host that still holds the first move unfinished settles it from the receipt.
	c := peerStore(t, "src-c", "cluster-src")
	if err := saveCrossSiteOutgoing(c, stale); err != nil {
		t.Fatal(err)
	}
	restoreCrossSiteReplica(t, c, crossSiteReplicated{Ended: crossSitePayload(t, b).Ended})
	if settled, _ := loadCrossSiteOutgoing(c, crossSiteLabVM); settled == nil || !settled.Done || settled.Outcome != "failed" || settled.Refused {
		t.Fatalf("the stale copy after adoption = %+v", settled)
	}
}

// Use the receipt's original end time when settling a stale copy. Each handback
// would otherwise restart the 30-day retention period.
func TestCrossSiteReceiptsExpireOnTheirOriginalTime(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	if result := l.migrate("move-1", l.mustAccept("accept-1")); result.Status != "running" {
		t.Fatalf("seal = %+v", result)
	}
	ended := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	restoreCrossSiteReplica(t, l.src, crossSiteReplicated{Ended: []crossSiteReceipt{{VMID: crossSiteLabVM, OperationID: "move-1", Outcome: "failed", EndedAt: ended}}})
	settled, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if settled == nil || !settled.Done || !settled.EndedAt.Equal(ended) {
		t.Fatalf("the settled copy = %+v", settled)
	}
	if payload := crossSitePayload(t, l.src); len(payload.Ended) != 0 {
		t.Fatalf("a receipt past its retention is still published: %+v", payload.Ended)
	}
}

// Admission can stop between saving the job and sealing the VM. Refuse an unsealed
// job without stopping the guest.
func TestCrossSiteJobWithoutItsSealNeverStopsTheGuest(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	accept := l.mustAccept("accept-1")
	job := &crossSiteOutgoing{VMID: crossSiteLabVM, Name: "Billing", OperationID: "move-1", Accept: accept, OwnerHostID: "src-1",
		Stage: protocol.CrossSiteStageStopping, WasRunning: true, StartedAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	if err := saveCrossSiteOutgoing(l.src, job); err != nil {
		t.Fatal(err)
	}
	job = l.run(l.src, crossSiteEnded)
	if job.Outcome != "failed" || !strings.Contains(job.Error, "did not start") || l.host.called("shutdown") != 0 {
		t.Fatalf("the unsealed job = %+v, shutdowns %d", job, l.host.called("shutdown"))
	}
}

// The accept and VM write fit separately but overflow the replica together.
// Hold the VM lock through sizing and saving so the waiting write sees the accept.
func TestCrossSiteAcceptAndAVMWriteNeverBothOverflow(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	addReadyMember(t, l.src, "src-2")
	at := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	in := crossSiteIncoming{RequestID: "accept-in", VMID: "55555555-5555-4555-8555-555555555555", TransferID: "xs-" + strings.Repeat("0", 24), TargetHostID: "src-1",
		Stage: crossSiteReserved, CreatedAt: at, ExpiresAt: at.Add(time.Hour), SourceFiles: []protocol.CrossSiteFile{{Index: 0, Kind: "disk"}},
		Files: []protocol.CrossSiteFileTarget{{Index: 0, Target: "/srv/src/in", Format: "qcow2"}}}
	fill, largest := replicaFiller(t, l.src)
	fill(largest(in) - 64)
	grow := func() error {
		return changeClusterStorageImport(l.src, crossSiteLabVM, func(record clusterVMRecord, _ bool) (*clusterVMRecord, error) {
			record.LayoutBlocked = strings.Repeat("g", 256)
			return &record, nil
		})
	}
	sizing, release := make(chan struct{}), make(chan struct{})
	crossSiteSizing = func() { close(sizing); <-release }
	t.Cleanup(func() { crossSiteSizing = func() {} })
	srcMembership, err := Membership(l.src)
	if err != nil {
		t.Fatal(err)
	}
	admitted := make(chan error, 1)
	go func() {
		_, err := crossSiteAdmit(context.Background(), l.src, &in, srcMembership.Generation)
		admitted <- err
	}()
	<-sizing
	grown := make(chan error, 1)
	go func() { grown <- grow() }()
	var growErr error
	held := true
	select {
	case growErr = <-grown:
		held = false
		t.Error("the VM write was not held while the accept was sized")
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	if err := <-admitted; err != nil {
		t.Fatalf("the accept = %v", err)
	}
	if held {
		growErr = <-grown
	}
	if !errors.Is(growErr, errClusterVMReplicaFull) {
		t.Fatalf("the VM write beside the accept = %v", growErr)
	}
	if !replicaFits(t, l.src) {
		t.Fatal("the replica no longer fits")
	}
}

// The first incoming record adds cross_site_sha256 to the replica. Count it at admission.
func TestCrossSiteFirstAcceptCountsTheReplicaDigest(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	addReadyMember(t, l.dst, "dst-2")
	at := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	template := crossSiteIncoming{RequestID: "accept-in", VMID: "55555555-5555-4555-8555-555555555555", TargetHostID: "dst-1",
		Stage: crossSiteReserved, CreatedAt: at, ExpiresAt: at.Add(time.Hour), SourceFiles: []protocol.CrossSiteFile{{Index: 0, Kind: "disk"}},
		Files: []protocol.CrossSiteFileTarget{{Index: 0, Target: "/srv/dst/in", Format: "qcow2"}}}
	filler := clusterVMRecord{ClusterID: "cluster-dst", VMID: "44444444-4444-4444-8444-444444444444", HostID: "dst-1", State: "stopped", Spec: *clusterVMTestSpec("44444444-4444-4444-8444-444444444444", "dst-1")}
	// admit accepts a copy of the record with n filler bytes in a VM record, which keeps the
	// cross-site state empty, and removes it again unless kept.
	admit := func(n int, keep bool) bool {
		t.Helper()
		filler.LayoutBlocked = strings.Repeat("a", n)
		writeClusterVMRecord(t, l.dst, filler)
		in := template
		if _, err := crossSiteAdmit(context.Background(), l.dst, &in, l.term()); err != nil {
			return false
		}
		if !keep {
			clusterCrossSiteMu.Lock()
			defer clusterCrossSiteMu.Unlock()
			if err := saveCrossSiteIncomingLocked(l.dst, crossSiteIncomingState{Transfers: map[string]crossSiteIncoming{}}); err != nil {
				t.Fatal(err)
			}
		}
		return true
	}
	low, high := 0, protocol.ClusterReplicaLimit
	for low < high {
		middle := (low + high + 1) / 2
		if admit(middle, false) {
			low = middle
		} else {
			high = middle - 1
		}
	}
	if !admit(low, true) || !replicaFits(t, l.dst) {
		t.Fatal("the first accept at the edge left a replica that does not fit")
	}
}

// A 409 during commit is provisional. If the destination undoes the commit,
// the source must still accept a later cancellation.
func TestCrossSiteCancelAfterAnUndoneCommitIsTaken(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	accept := l.mustAccept("accept-1")
	l.migrate("move-1", accept)
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	if result := l.cancel("cancel-1"); result.Status == "failed" {
		t.Fatalf("the first cancel = %+v", result)
	}
	setStage := func(stage string) {
		t.Helper()
		if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error { r.Stage = stage; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	setStage(crossSiteCommitting)
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	membership, _ := Membership(l.src)
	if next, result := stepCancelClusterCrossSite(context.Background(), l.src, membership.Generation, job, func() error { return nil }); !next {
		t.Fatalf("the cancel the destination refused while committing = %+v", result)
	}
	// The destination undoes its commit; it never confirmed it.
	setStage(crossSiteReserved)
	if result := l.cancel("cancel-2"); result.Status == "failed" {
		t.Fatalf("the cancel after the undone commit = %+v", result)
	}
	job = l.run(l.src, crossSiteEnded)
	if record, _ := l.srcRecord(); job.Outcome != "failed" || record.PendingCrossSite != nil {
		t.Fatalf("the cancelled move: %+v, seal %+v", job, record.PendingCrossSite)
	}
}

// Adoption marks unfinished commits as possibly sent and preserves the save time
// so the payload stays within the size checked at admission.
func TestCrossSiteAdoptionNeverGrowsTheJobs(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	handed := crossSitePayload(t, l.src)
	saved := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	handed.Jobs[0].CommitSent, handed.Jobs[0].UpdatedAt = false, saved
	sized, err := json.Marshal(handed)
	if err != nil {
		t.Fatal(err)
	}
	b := peerStore(t, "src-b", "cluster-src")
	restoreCrossSiteReplica(t, b, handed)
	adopted, err := crossSiteReplicaPayload(b)
	if err != nil {
		t.Fatal(err)
	}
	job, _ := loadCrossSiteOutgoing(b, crossSiteLabVM)
	if len(adopted) > len(sized) || !job.CommitSent || !job.UpdatedAt.Equal(saved) {
		t.Fatalf("adoption grew the payload from %d to %d bytes (commit sent %v, saved %v)", len(sized), len(adopted), job.CommitSent, job.UpdatedAt)
	}
}

// Drop copy fields so the destination's 410 and the sender's abort fit even in a full
// replica. Include the explanation only if space permits.
func TestCrossSiteRefusalDuringTheCopySavesAtTheLimit(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	addSizedMember(t, l.src, "src-2")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	setAgentSeam(t, &crossSiteMembersEvery, 0)
	restoreCrossSiteIncoming(t, l.dst)
	fillToEdge(t, l.src)
	l.tick(l.src)
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if !job.Refused || !job.NeedsAttention || job.AbortSend || !contains(l.plane.aborted, job.Accept.TransferID) {
		t.Fatalf("the refusal at the limit: refused %v, attention %v, abort pending %v, aborted %v", job.Refused, job.NeedsAttention, job.AbortSend, l.plane.aborted)
	}
	if !replicaFits(t, l.src) {
		t.Fatal("the replica no longer fits")
	}
}

// A repeated cancel returns the pending result without a write that could overflow the replica.
func TestCrossSiteRepeatedCancelWritesNothing(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	addSizedMember(t, l.src, "src-2")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	if result := l.cancel("cancel-1"); result.Status == "failed" {
		t.Fatalf("the first cancel = %+v", result)
	}
	fillToEdge(t, l.src)
	before, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if result := l.cancel("cancel-1-sent-again"); result.Status == "failed" {
		t.Fatalf("the cancel sent again = %+v", result)
	}
	if after, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM); after.CancelOperationID != "cancel-1" || !after.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatalf("the cancel sent again rewrote the job: operation %q, saved %v (was %v)", after.CancelOperationID, after.UpdatedAt, before.UpdatedAt)
	}
}

// Hold the VM's accept slot from supersession through saving the reply to prevent a newer
// request from discarding the reservation. Report success only if that same record is still reserved.
func TestCrossSiteAcceptNeverAnswersADiscardedReservation(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	source := l.sourceAnswer()
	reserve := crossSiteCreateReservation
	reserved, release := make(chan string, 1), make(chan struct{})
	var paused atomic.Bool
	setAgentSeam(t, &crossSiteCreateReservation, func(s *Store, r diskTransferReservation) (string, error) {
		token, err := reserve(s, r)
		if paused.CompareAndSwap(false, true) {
			reserved <- r.TransferID
			<-release
		}
		return token, err
	})
	first := make(chan protocol.ClusterResult, 1)
	go func() { first <- l.accept("accept-1", source) }()
	id := <-reserved
	newer := make(chan protocol.ClusterResult, 1)
	go func() { newer <- l.accept("accept-2", source) }()
	for deadline := time.Now().Add(5 * time.Second); ; {
		crossSiteAccepting.Lock()
		slot := crossSiteAccepting.slots[crossSiteLabVM]
		waiting := slot != nil && slot.users >= 2
		crossSiteAccepting.Unlock()
		if waiting {
			break
		}
		select {
		case res := <-newer:
			t.Fatalf("newer accept returned before waiting on the accept slot: %+v", res)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for newer accept to queue on the accept slot")
		}
		time.Sleep(time.Millisecond)
	}
	in, _, _ := readCrossSiteIncoming(l.dst, id)
	if in.Stage != crossSiteReserved {
		t.Errorf("a newer accept discarded the reservation of one waiting for its answer: %s", in.Stage)
	}
	if _, err := crossSiteCancelIncoming(context.Background(), l.dst, in, l.term()); err != nil {
		t.Errorf("the cancel while the target reserved = %v", err)
	}
	close(release)
	if result := <-first; result.Status == "succeeded" {
		t.Errorf("an accept whose reservation was cancelled while the target reserved = %+v", result)
	}
	if result := <-newer; result.Status != "succeeded" {
		t.Errorf("the newer accept = %+v", result)
	}
}

// Recheck the caller after sizing so a cancelled accept saves nothing.
func TestCrossSiteAcceptSizedAfterItsCallerLeftSavesNothing(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	at := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	in := crossSiteIncoming{RequestID: "accept-in", VMID: "55555555-5555-4555-8555-555555555555", TargetHostID: "dst-1",
		Stage: crossSiteReserved, CreatedAt: at, ExpiresAt: at.Add(time.Hour), SourceFiles: []protocol.CrossSiteFile{{Index: 0, Kind: "disk"}},
		Files: []protocol.CrossSiteFileTarget{{Index: 0, Target: "/srv/dst/in", Format: "qcow2"}}}
	ctx, cancel := context.WithCancel(context.Background())
	setAgentSeam(t, &crossSiteSizing, func() { cancel() })
	if _, err := crossSiteAdmit(ctx, l.dst, &in, l.term()); err == nil || !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("an accept sized after its caller left = %v", err)
	}
	clusterCrossSiteMu.Lock()
	state, _ := loadCrossSiteIncomingLocked(l.dst)
	clusterCrossSiteMu.Unlock()
	if len(state.Transfers) != 0 {
		t.Fatalf("records = %d", len(state.Transfers))
	}
}
