// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// A clone copies one snapshot point of a VM into a new, stopped VM on any host of the cluster and
// any storage that host has. The source VM's host runs it as one snapshot operation, whose
// unsettled journal entry holds the source VM until the copy has been read from it: the VM's own
// commands wait for it (nextManagedCommand), and so does a move of the VM
// (localClusterVMBackupRefusal). No disk is staged on the way. On the source's host the clone is
// written straight from the point's layers into the chosen storage; for another host, the point's
// chain is received onto the chosen storage there and the clone written from it. The host the copy
// goes to registers it as a restore as new does: it admits the new VM against what it knows and
// agrees its name and MAC addresses with every other host it reaches (agreeRestoreClaim), before
// anything is copied there, then writes and defines it on its own storage. The registration runs
// in the background on that host (takeCloneStep), and each drive on the source's host watches it,
// and a copy on its way, for at most cloneWatchWindow. Once the copy has been read the clone
// releases the source VM (cloneReleased), and only follows the registration. Every step continues
// from what is durable on either host, so a re-drive or an exact retry is the same operation.

var (
	planSnapshotClone          = (*vmhost.ManagedEngine).PlanSnapshotClone
	snapshotCloneSpec          = (*vmhost.ManagedEngine).SnapshotCloneSpec
	journaledClone             = (*vmhost.ManagedEngine).JournaledCommand
	stageSnapshotCloneFirmware = (*vmhost.ManagedEngine).StageSnapshotCloneFirmware
	holdCloneSource            = (*vmhost.ManagedEngine).HoldCloneSource
	releaseCloneSource         = (*vmhost.ManagedEngine).ReleaseCloneSource
	// The clone's folder is under the disk-transfer source folder, so its firmware state is sent
	// from there.
	cloneStagingBaseDir = func(s *Store) string { return filepath.Join(s.dir, "disk-transfer-source", "snapshot-clone") }
	// cloneOnHost asks the host a clone goes to for one step. Tests replace it.
	cloneOnHost = postCloneStep
	// clonePollInterval is the wait between readings of a copy on its way or a registration on
	// another host, and cloneWatchWindow how long one drive watches them before it gives the
	// host's snapshot slot back: the next drive goes on. cloneRegisterWait is how long the peer
	// route waits for a registration before it answers that the registration is running.
	clonePollInterval = 3 * time.Second
	cloneWatchWindow  = 20 * time.Second
	cloneRegisterWait = 20 * time.Second
)

// cloneSeal describes a clone's copy: the source's definition at the point, each disk's chain on
// the source's host, head first, and the firmware state staged in the clone's folder there. The
// source's host saves it before anything is copied, and the host the copy goes to registers from
// what it names.
type cloneSeal struct {
	Source   protocol.VMCreateSpec             `json:"source"`
	Disks    [][]vmhost.MigrationDiskLayer     `json:"disks"`
	Firmware []protocol.BackupFirmwareArtifact `json:"firmware,omitempty"`
}

func (seal cloneSeal) valid() error {
	if protocol.ValidateVMSpec(seal.Source) != nil || len(seal.Disks) == 0 || len(seal.Disks) != len(seal.Source.Disks) {
		return errors.New("the clone's copy is described wrongly")
	}
	for _, chain := range seal.Disks {
		if len(chain) == 0 {
			return errors.New("the clone's copy names a disk with no image")
		}
		for _, layer := range chain {
			if !filepath.IsAbs(layer.Path) || filepath.Clean(layer.Path) != layer.Path || layer.Bytes <= 0 {
				return errors.New("the clone's copy names an invalid image")
			}
		}
	}
	for _, f := range seal.Firmware {
		if f.Valid() != nil || filepath.Base(f.Filename) != f.Filename || strings.HasSuffix(f.Filename, ".json") {
			return errors.New("the clone's copy names an invalid file")
		}
	}
	return nil
}

// cloneClaim is what the host registering a clone admitted it with, kept beside the copy until the
// clone settles, and whether every host it reached agreed it. Restore claims and admissions count
// it as a restore as new's (cloneClaims), while its sender is a host of the cluster.
type cloneClaim struct {
	Spec      protocol.VMCreateSpec `json:"spec"`
	Confirmed bool                  `json:"confirmed,omitempty"`
	// A network ID can be reassigned to another bridge while the disks are copied.
	Bridges map[string]string `json:"bridges,omitempty"`
	// Sender is the host that sends the clone (sender.json).
	Sender string `json:"-"`
}

// Check the target's shared networks at admission and again before definition. An
// inherited adapter may be left out, but an explicit choice must still work.
func (claim *cloneClaim) checkBridges(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, phase string, explicit bool) error {
	if len(claim.Spec.NICs) == 0 {
		return nil
	}
	networks, err := engine.AppliedNetworks()
	if err != nil {
		return err
	}
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	// The master must see the claim before the final check so it can hold these
	// bridges until this host reports the VM or discards the copy.
	var publishErr error
	if phase == "define" && membership.MasterHostID != s.State.HostID {
		publishErr = publishClusterVMInventory(ctx, s, false, "")
	}
	for _, n := range networks {
		pinned := claim.Bridges[n.ID]
		if n.Kind != "shared" && pinned == "" || !clusterVMUsesResource(claim.Spec, "network", n.ID) {
			continue
		}
		switch {
		case publishErr != nil:
			err = errors.New("the cluster master could not record the clone's networks")
		case n.Source == "" || pinned != "" && pinned != n.Source:
			err = errors.New("the shared bridge changed during the copy")
		default:
			err = checkCloneBridge(ctx, s, membership, n, phase)
		}
		if err != nil {
			if explicit {
				return clusterVMPlacementRefusal("cannot connect the copy to network " + n.ID + ": " + err.Error())
			}
			claim.Spec.NICs = slices.DeleteFunc(claim.Spec.NICs, func(nic protocol.VMNIC) bool { return nic.NetworkID == n.ID })
			continue
		}
		if claim.Bridges == nil {
			claim.Bridges = map[string]string{}
		}
		claim.Bridges[n.ID] = n.Source
	}
	return nil
}

func checkCloneBridge(ctx context.Context, s *Store, membership protocol.ClusterMembership, n protocol.NetworkRegistration, phase string) error {
	if membership.MasterHostID == s.State.HostID {
		return sharedBridgePlacement(s, membership, s.State.HostID, n)
	}
	if err := localSharedNetworkFailure(s, n); err != nil {
		return err
	}
	master, err := ClusterMasterURL(s)
	if err != nil {
		return err
	}
	client, err := ClusterPeerClient(s, master)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	current, err := fetchClusterNetwork(ctx, s, client, master, n.ID, url.Values{"for_clone": {phase}})
	if err != nil || current.Kind != "shared" || current.Source != n.Source {
		return errors.New("the cluster master could not confirm the shared bridge")
	}
	return nil
}

func cloneStagingDir(s *Store, operationID string) string {
	return filepath.Join(cloneStagingBaseDir(s), operationID)
}

// cloneTransferID names the disk transfer of a clone's copy, and cloneEngineOp the registration's
// engine operation: the clone's own on the source's host, and on another host one derived from the
// clone's and the sender's, which is no Controller task there and which only the sender finds.
func cloneTransferID(operationID string) string { return cloneDerivedID("transfer", operationID) }

func cloneEngineOp(s *Store, from, operationID string) string {
	if from == s.State.HostID {
		return operationID
	}
	return cloneDerivedID("registration", from+"\x00"+operationID)
}

const cloneDerivedPrefix = "clone-in-"

func cloneDerivedID(kind, operationID string) string {
	sum := sha256.Sum256([]byte("snapshot-clone-" + kind + "\x00" + operationID))
	return cloneDerivedPrefix + kind[:1] + hex.EncodeToString(sum[:14])
}

func writeCloneJSON(s *Store, dir, name string, v any) error {
	if err := mkdirDiskTransferState(s, dir); err != nil {
		return err
	}
	return writeDiskTransferJSON(filepath.Join(dir, name), v)
}

func readCloneSeal(dir string) (cloneSeal, bool) {
	var seal cloneSeal
	found, err := readDiskTransferJSON(filepath.Join(dir, "seal.json"), &seal)
	if !found || err != nil || seal.valid() != nil {
		return cloneSeal{}, false
	}
	return seal, true
}

// cloneReleased reports whether a clone on the source's host has read its copy and given the
// source VM back: its journal entry no longer holds the VM (JournalEntry.Released).
func cloneReleased(s *Store, operationID string) bool {
	_, err := os.Stat(filepath.Join(cloneStagingDir(s, operationID), "released"))
	return err == nil
}

// cloneSender checks, on the host a clone goes to, that from is the host that sends it. The first
// step that leaves anything here records that host (record), and a step from any other host is
// refused. known reports whether a host is recorded.
func cloneSender(s *Store, operationID, from string, record bool) (known bool, err error) {
	dir := cloneStagingDir(s, operationID)
	var sender string
	if known, err = readDiskTransferJSON(filepath.Join(dir, "sender.json"), &sender); err != nil {
		// sweepClones removes it, and the clone's next drive starts again here.
		return known, errors.New("this host cannot read what it saved for the clone; Core clears it and tries again")
	}
	switch {
	case known && sender != from:
		return true, errCloneNotSender
	case !known && record:
		return true, writeCloneJSON(s, dir, "sender.json", from)
	}
	return known, nil
}

var errCloneNotSender = errors.New("the clone belongs to another host")

// cloneClaims lists the claims readCloneClaims can read, for the checks of a new VM's name and
// addresses: one damaged claim must not stop every restore and create in the cluster.
// The caller holds restoreAdmissionMu, which every claim's change takes.
func cloneClaims(s *Store) map[string]cloneClaim {
	claims, _ := readCloneClaims(s)
	return claims
}

// readCloneClaims lists the claims of the clones this host registers, by operation, each with the
// host that sends it, or "" when a removal that was cut short left only the claim. A deletion must
// not go by the list when there is an error: a claim that cannot be read may be missing from it.
func readCloneClaims(s *Store) (map[string]cloneClaim, error) {
	claims := map[string]cloneClaim{}
	entries, err := os.ReadDir(cloneStagingBaseDir(s))
	if errors.Is(err, os.ErrNotExist) {
		return claims, nil
	}
	for _, entry := range entries {
		dir := filepath.Join(cloneStagingBaseDir(s), entry.Name())
		var claim cloneClaim
		found, readErr := readDiskTransferJSON(filepath.Join(dir, "claim.json"), &claim)
		if found && readErr == nil {
			_, readErr = readDiskTransferJSON(filepath.Join(dir, "sender.json"), &claim.Sender)
		}
		if readErr != nil {
			err = readErr
		} else if found {
			claims[entry.Name()] = claim
		}
	}
	return claims, err
}

// cloneLeftOutNote names the networks of the source's adapters that the copy does not use: private
// ones, which a copy never joins, and those its host does not have. When the operator chose each
// adapter's network, no adapter was left out unasked.
func cloneLeftOutNote(source []protocol.VMNIC, networkIDs []string, admitted []protocol.VMNIC) string {
	if networkIDs != nil {
		return ""
	}
	joined := map[string]int{}
	for _, nic := range admitted {
		joined[nic.NetworkID]++
	}
	var left []string
	for _, nic := range source {
		if nic.NetworkID != "" && joined[nic.NetworkID] == 0 && !slices.Contains(left, nic.NetworkID) {
			left = append(left, nic.NetworkID)
		}
	}
	if len(left) == 0 {
		return ""
	}
	return "the copy has no connection to network " + strings.Join(left, ", ") + ": connect it from the VM's network settings"
}

// cloneStep is one step the source's host asks of the host its clone goes to: reserve the files the
// copy is received into (claiming the new VM first, which checks the copy fits), register the copy
// (without a seal only report a registration), or abort and remove what the clone left there.
type cloneStep struct {
	Step        string                        `json:"step"`
	OperationID string                        `json:"operation_id"`
	Request     protocol.SnapshotCloneRequest `json:"request"`
	Seal        *cloneSeal                    `json:"seal,omitempty"`
}

// cloneReply answers a step. Status is ok, or for a registration absent, running, succeeded, failed
// or needs_attention; failed is final. Error is the reason, or a successful registration's note.
// Reserve answers where each file goes and the token to send them with.
type cloneReply struct {
	Status string             `json:"status"`
	Error  string             `json:"error,omitempty"`
	Token  string             `json:"token,omitempty"`
	Files  []diskTransferFile `json:"files,omitempty"`
}

// executeSnapshotClone runs a clone on the source VM's host. It describes the point's copy, sends
// the point's chain to the host it goes to when that is another host, and has it registered there. Once the copy has been read it releases the source VM. A registration that
// outlived the clone's folder here decides the clone.
func executeSnapshotClone(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, cmd protocol.Command, order uint64) (protocol.Result, error) {
	observed := time.Now().UTC()
	result := func(status, message string) (protocol.Result, error) {
		return protocol.Result{OperationID: cmd.OperationID, Status: status, Error: message, ObservedAt: observed}, nil
	}
	if cmd.VM == nil || cmd.Snapshot == nil || cmd.Snapshot.Clone == nil || cmd.Snapshot.Target != nil && cmd.Snapshot.ValidFor(cmd.Kind) != nil {
		return result("failed", "invalid snapshot clone request")
	}
	req, op := *cmd.Snapshot.Clone, cmd.OperationID
	dir := cloneStagingDir(store, op)
	remote := req.HostID != "" && req.HostID != store.State.HostID
	var to *protocol.ClusterMember
	var gone string // why a remote clone has no host to go to
	if remote {
		membership, err := Membership(store)
		if err != nil {
			return result("needs_attention", err.Error())
		}
		member, ok := clusterMemberByID(membership, req.HostID)
		switch {
		case !ok:
			gone = "host " + req.HostID + " is not a member of this VM's cluster"
		case member.Status == "ejected":
			gone = "host " + req.HostID + " has left this VM's cluster"
		default:
			if member.Status != "ready" {
				return result("needs_attention", "host "+req.HostID+" is not ready; the clone goes on once it is")
			}
			// Members reach the master through the address they know it by.
			if member.PeerOrigin == "" && member.HostID == membership.MasterHostID {
				if member.PeerOrigin, err = ClusterMasterURL(store); err != nil {
					return result("needs_attention", err.Error())
				}
			}
			to = &member
		}
	}
	deadline := time.Now().Add(cloneWatchWindow)
	step := func(name string, seal *cloneSeal) cloneReply {
		request := cloneStep{Step: name, OperationID: op, Request: req, Seal: seal}
		for {
			var reply cloneReply
			if to == nil {
				reply = takeCloneStep(ctx, store, store.State.HostID, request)
			} else if answer, err := cloneOnHost(ctx, store, *to, request); errors.As(err, new(cloneRefusal)) {
				return cloneReply{Status: "failed", Error: "host " + to.HostID + " refused the clone: " + err.Error()}
			} else if err != nil {
				return cloneReply{Status: "needs_attention", Error: "host " + to.HostID + " did not answer the clone: " + err.Error()}
			} else {
				reply = answer
			}
			if reply.Status != "running" {
				return reply
			}
			if !time.Now().Before(deadline) || ctx.Err() != nil {
				return cloneReply{Status: "needs_attention", Error: "the copy is still being registered"}
			}
			select {
			case <-ctx.Done():
			case <-time.After(clonePollInterval):
			}
		}
	}
	released := cloneReleased(store, op)
	// release gives the source VM back once the copy has been read from it, with any volumes the
	// clone held: a clone of the VM's current state first deletes the snapshot it took for itself.
	release := func(seal cloneSeal) error {
		if released {
			return nil
		}
		if err := removeClonePoint(ctx, store, engine, cmd, order); err != nil {
			return err
		}
		releaseCloneSource(engine, ctx, seal.Source.ID)
		released = true
		return writeCloneJSON(store, dir, "released", true)
	}
	settle := func(status, message string) (protocol.Result, error) {
		// Only a described copy was ever read or sent, so only then can the target hold any of it.
		if seal, sealed := readCloneSeal(dir); sealed {
			if remote {
				if to != nil && status == "failed" {
					// A host that refuses the abort holds nothing of the clone's.
					if reply := step("abort", nil); reply.Status != "ok" && reply.Status != "failed" {
						return result("needs_attention", "the clone failed ("+message+"), and what it left on host "+to.HostID+" is not removed yet: "+reply.Error)
					}
				}
				if err := abortDiskTransferSend(ctx, store, cloneTransferID(op)); err != nil {
					return result("needs_attention", err.Error())
				}
			}
			if !released {
				releaseCloneSource(engine, ctx, seal.Source.ID)
			}
		}
		if !released {
			if err := removeClonePoint(ctx, store, engine, cmd, order); err != nil {
				return result("needs_attention", err.Error())
			}
		}
		if err := os.RemoveAll(dir); err != nil {
			return result("needs_attention", err.Error())
		}
		return result(status, message)
	}
	decide := func(reply cloneReply) (protocol.Result, error) {
		switch {
		case reply.Status == "succeeded", reply.Status == "failed":
			return settle(reply.Status, reply.Error)
		case ctx.Err() != nil:
			// An interrupted drive leaves the clone as it is for the next one.
			return protocol.Result{OperationID: op}, ctx.Err()
		case reply.Status == "absent":
			return result("needs_attention", "the copy is not registered yet")
		}
		return result("needs_attention", reply.Error)
	}
	if gone != "" {
		// Such a host holds nothing of the cluster's: the clone ends here.
		return settle("failed", gone)
	}
	seal, sealed := readCloneSeal(dir)
	if !sealed {
		if reply := step("register", nil); reply.Status != "absent" {
			return decide(reply)
		}
		if released {
			return settle("failed", "the clone's copy is no longer described on this host")
		}
		if cmd.Snapshot.Target == nil {
			return settle("failed", ErrSnapshotTargetNotFound.Error())
		}
		plan, err := planSnapshotClone(engine, ctx, *cmd.Snapshot.Target)
		if err != nil {
			return settle("failed", err.Error())
		}
		seal = cloneSeal{Source: plan.Spec, Disks: plan.Disks}
		if err = os.RemoveAll(dir); err == nil {
			err = os.MkdirAll(dir, 0700)
		}
		if err != nil {
			return result("needs_attention", err.Error())
		}
		if seal.Firmware, err = stageSnapshotCloneFirmware(engine, ctx, plan, dir); err != nil {
			if ctx.Err() != nil {
				return protocol.Result{OperationID: op}, ctx.Err()
			}
			return settle("failed", "copying the snapshot's firmware state failed: "+err.Error())
		}
		if err = writeCloneJSON(store, dir, "seal.json", seal); err != nil {
			return settle("failed", err.Error())
		}
	}
	if to != nil {
		if reply := sendClone(ctx, store, engine, *to, op, seal, dir, deadline, step); reply.Status != "ok" {
			return decide(reply)
		}
		if err := release(seal); err != nil {
			return result("needs_attention", err.Error())
		}
	}
	reply := step("register", &seal)
	if reply.Status == "absent" {
		// Only a host that no longer holds the copy answers a described one so.
		reply = cloneReply{Status: "failed", Error: "host " + req.HostID + " no longer holds the clone's copy"}
	}
	if to == nil {
		// The copy has been read once the clone is defined here.
		if _, defined, _ := restoredOutputs(engine, op); defined {
			if err := release(seal); err != nil {
				return result("needs_attention", err.Error())
			}
		}
	}
	return decide(reply)
}

// removeClonePoint deletes the snapshot a clone of the VM's current state took for itself. A point
// already gone is removed.
func removeClonePoint(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, cmd protocol.Command, order uint64) error {
	if !cloneCurrent(cmd) {
		return nil
	}
	remove := protocol.Command{OperationID: cloneCleanupID(cmd.OperationID), Kind: "snapshot-delete", VM: cmd.VM, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: cmd.Snapshot.SnapshotID}}
	removed, err := cloneStepDrive(ctx, store, engine, remove, order+2)
	switch {
	case err != nil:
	case removed.Status == "succeeded", removed.Status == "failed" && removed.Error == ErrSnapshotTargetNotFound.Error():
		return nil
	default:
		err = errors.New(removed.Error)
	}
	return errors.New("the clone's temporary snapshot is not removed yet: " + err.Error())
}

// sendClone sends the point's chain and the staged firmware state to the host the clone goes to,
// resuming a copy already on its way, and watches it until deadline. The source's layers stay
// readable until the clone releases the source or settles.
func sendClone(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, to protocol.ClusterMember, operationID string, seal cloneSeal, dir string, deadline time.Time, step func(string, *cloneSeal) cloneReply) cloneReply {
	id := cloneTransferID(operationID)
	for {
		progress, err := diskTransferSendStatus(s, id)
		switch {
		case err != nil && !errors.Is(err, errDiskTransferUnknown):
			return cloneReply{Status: "needs_attention", Error: err.Error()}
		case err == nil && progress.State == "done":
			return cloneReply{Status: "ok"}
		case err == nil && progress.State == "failed" && !progress.Retryable:
			return cloneReply{Status: "failed", Error: "sending the copy to host " + to.HostID + " failed: " + progress.Error}
		case err != nil || progress.State == "failed":
			// Held until the copy is done, or the clone settles.
			if err := holdCloneSource(engine, ctx, seal.Source.ID); err != nil {
				return cloneReply{Status: "needs_attention", Error: err.Error()}
			}
			reply := step("reserve", &seal)
			if reply.Status != "ok" {
				return reply
			}
			files, err := cloneSendFiles(seal, dir, reply.Files)
			if err != nil {
				return cloneReply{Status: "failed", Error: "host " + to.HostID + " answered for another copy: " + err.Error()}
			}
			job := diskTransferSendJob{TransferID: id, Endpoint: to.PeerOrigin, PinSHA256: to.CertificateSHA256, Token: reply.Token, Files: files}
			if err := startDiskTransferSend(s, job); err != nil {
				return cloneReply{Status: "needs_attention", Error: "sending the copy to host " + to.HostID + " did not start: " + err.Error()}
			}
		}
		if !time.Now().Before(deadline) || ctx.Err() != nil {
			return cloneReply{Status: "needs_attention", Error: "the copy is still on its way to host " + to.HostID}
		}
		select {
		case <-ctx.Done():
		case <-time.After(clonePollInterval):
		}
	}
}

// cloneSendFiles is what the source's host sends for a clone, from its own description of the
// copy: each layer of every disk's chain, then the staged firmware state. Only where each file goes
// comes from the host it goes to, so that host never names what is read here.
func cloneSendFiles(seal cloneSeal, dir string, targets []diskTransferFile) ([]diskTransferFile, error) {
	var files []diskTransferFile
	for _, chain := range seal.Disks {
		for _, layer := range chain {
			files = append(files, diskTransferFile{Source: layer.Path, Size: layer.Bytes, Format: "qcow2"})
		}
	}
	for _, f := range seal.Firmware {
		files = append(files, diskTransferFile{Source: filepath.Join(dir, f.Filename), Size: f.Size, Format: "raw"})
	}
	if len(targets) != len(files) {
		return nil, errors.New("the number of files differs")
	}
	for i, t := range targets {
		files[i].Index, files[i].Target, files[i].BackingTarget, files[i].VirtualBytes = i, t.Target, t.BackingTarget, t.VirtualBytes
	}
	return files, nil
}

// cloneIncoming is where a clone's copy is received on this host, the one it goes to: every layer
// of each disk's chain, head first, onto the storage that disk goes to, each rebased on the next,
// then the firmware state staged with the transfer. Sources are the source host's.
func cloneIncoming(s *Store, operationID string, req protocol.SnapshotCloneRequest, seal cloneSeal) ([]diskTransferFile, error) {
	clone, err := vmhost.BuildSnapshotCloneSpec(seal.Source, req, s.State.ClusterID, s.State.HostID)
	if err != nil {
		return nil, err
	}
	layers := make([]int, len(seal.Disks))
	for i, chain := range seal.Disks {
		layers[i] = len(chain)
	}
	targets, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).SnapshotCloneIncoming(clone, operationID, layers)
	if err != nil {
		return nil, err
	}
	var files []diskTransferFile
	for i, chain := range seal.Disks {
		for k, layer := range chain {
			f := diskTransferFile{Index: len(files), Source: layer.Path, Target: targets[i][k], Size: layer.Bytes, Format: "qcow2"}
			if diskTransferBlock(f.Target) {
				// The receiver makes a volume that holds the layer.
				f.VirtualBytes = layer.Bytes
			}
			if k+1 < len(chain) {
				f.BackingTarget = targets[i][k+1]
			}
			files = append(files, f)
		}
	}
	stage := diskTransferStageDir(s, cloneTransferID(operationID))
	for _, f := range seal.Firmware {
		// The sender names its own staged file.
		files = append(files, diskTransferFile{Index: len(files), Source: "/" + f.Filename, Target: filepath.Join(stage, f.Filename), Size: f.Size, Format: "raw"})
	}
	return files, nil
}

// answerCloneStep takes one step other than a registration on the host a clone goes to; from is
// the source's host.
func answerCloneStep(ctx context.Context, s *Store, from string, step cloneStep) cloneReply {
	refused := func(err error) cloneReply { return cloneReply{Status: "failed", Error: placementError(err)} }
	if step.Seal != nil && step.Seal.valid() != nil {
		return refused(step.Seal.valid())
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	switch step.Step {
	case "reserve":
		// The new VM holds its name and addresses, and the volumes it receives, before any arrive.
		if _, err := claimClone(ctx, s, engine, from, step); errors.As(err, new(clusterVMPlacementRefusal)) {
			return failClone(ctx, s, from, step, err.Error())
		} else if err != nil {
			return cloneReply{Status: "needs_attention", Error: err.Error()}
		}
		files, err := cloneIncoming(s, step.OperationID, step.Request, *step.Seal)
		if err != nil {
			return refused(err)
		}
		reservation := diskTransferReservation{TransferID: cloneTransferID(step.OperationID), Files: files, ExpiresAt: diskTransferNow().Add(clusterVMCopyReservationTTL)}
		token, err := createDiskTransferReservation(s, reservation)
		if errors.Is(err, errDiskTransferGone) {
			return refused(err)
		} else if err != nil {
			return cloneReply{Status: "needs_attention", Error: err.Error()}
		}
		return cloneReply{Status: "ok", Token: token, Files: files}
	case "abort":
		if err := discardClone(ctx, s, step.OperationID, from, &step.Request, true); err != nil {
			return cloneReply{Status: "needs_attention", Error: err.Error()}
		}
		return cloneReply{Status: "ok"}
	}
	return refused(errors.New("unknown clone step"))
}

// claimClone admits a clone's new VM on this host, after checking its storage has room for the
// clone and for the copy on its way from another host, and agrees its name and MAC addresses with
// every other host it reaches. The admission is kept beside the copy (claim.json) with the host
// that sends the clone (sender.json). Every call agrees it again: another host holds an accepted
// claim only in memory, so one that restarted meanwhile may have given the name to a VM of its
// own, which refuses the claim now, before anything is written. A clusterVMPlacementRefusal fails
// the clone.
func claimClone(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, from string, step cloneStep) (cloneClaim, error) {
	op, engineOp, dir := step.OperationID, cloneEngineOp(s, from, step.OperationID), cloneStagingDir(s, step.OperationID)
	var claim cloneClaim
	if _, err := cloneSender(s, op, from, true); err != nil {
		return claim, err
	}
	claimed, err := readDiskTransferJSON(filepath.Join(dir, "claim.json"), &claim)
	if errors.As(err, new(*fs.PathError)) {
		return claim, errors.New("this host cannot read what it saved for the clone; Core tries again")
	} else if err != nil {
		return claim, clusterVMPlacementRefusal("this host could not read what it saved for the clone; clone the VM again")
	}
	if !claimed {
		var incoming map[string]uint64
		if from != s.State.HostID {
			files, err := cloneIncoming(s, op, step.Request, *step.Seal)
			if err != nil {
				return claim, clusterVMPlacementRefusal(err.Error())
			}
			registrations, checks := engine.AppliedStorage()
			if !managedVMChecksReady(checks) {
				return claim, errors.New("this host's storage records are unavailable")
			}
			repositories, _, err := checkDiskTransferTargets(s, diskTransferReservation{TransferID: cloneTransferID(op), Files: files}, registrations)
			if err != nil {
				return claim, clusterVMPlacementRefusal(err.Error())
			}
			incoming = diskTransferSpace(files, repositories)
		}
		spec, err := snapshotCloneSpec(engine, ctx, step.Seal.Source, step.Request, s.State.ClusterID, s.State.HostID, incoming)
		if err == nil {
			var placed vmhost.RestoreOutputs
			placed, err = restorePlan(engine, engineOp, spec)
			spec = placed.Spec
		}
		if err != nil {
			return claim, clusterVMPlacementRefusal(err.Error())
		}
		claim.Spec = spec
	}
	if err := claim.checkBridges(ctx, s, engine, "admit", step.Request.NetworkIDs != nil); err != nil {
		return claim, err
	}
	if !claimed {
		// Admitted one at a time with restores, and held from here on (cloneClaims).
		restoreAdmissionMu.Lock()
		claim.Spec, err = admitRestoredVM(ctx, s, claim.Spec, op, "")
		if err == nil {
			err = writeCloneJSON(s, dir, "claim.json", claim)
		}
		restoreAdmissionMu.Unlock()
		if err != nil {
			return claim, err
		}
		// A master that cannot be asked below learns of the claim from this host's next report.
		requestClusterVMInventory(s)
	}
	// The native checks, then every host this one reaches agrees the claim.
	err = placeRestoredVM(ctx, s, claim.Spec, engineOp)
	var taken map[string]bool
	if err == nil {
		taken, err = agreeRestoreClaim(ctx, s, claim.Spec, op)
	}
	if err == nil {
		err = confirmRestoreClaim(s, op, &claim.Spec, taken, func(next protocol.VMCreateSpec) error {
			return writeCloneJSON(s, dir, "claim.json", cloneClaim{Spec: next, Bridges: claim.Bridges, Confirmed: true})
		})
	}
	return claim, err
}

// registerClone registers a clone's copy on this host as a restore as new: claimed, written and
// defined. A clone on the source's host is written from the point's layers, which stay readable
// meanwhile; one from another host from the chain received here. Each call continues from what is
// durable: a definition is only finished. Without a seal it only reports a registration.
func registerClone(ctx context.Context, s *Store, from string, step cloneStep) cloneReply {
	op, remote := step.OperationID, from != s.State.HostID
	engineOp, src := cloneEngineOp(s, from, op), vmhost.RestoreSource{Dir: cloneStagingDir(s, op)}
	if remote {
		src.Dir = diskTransferStageDir(s, cloneTransferID(op))
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	attention := func(message string) cloneReply { return cloneReply{Status: "needs_attention", Error: message} }
	out, defined, err := restoredOutputs(engine, engineOp)
	if err != nil {
		return attention(err.Error())
	}
	switch {
	case defined && (out.Spec.ID != step.Request.NewVMID || out.Spec.Name != step.Request.NewVMName):
		return attention("the clone has a journal that is not its registration; inspect before retry")
	case defined:
		// A registration that began is defined again only from its saved settings.
		if err := restoreDefine(engine, ctx, engineOp, out, false); err != nil {
			return attention(err.Error())
		}
	case step.Seal == nil:
		return cloneReply{Status: "absent"}
	default:
		seal := *step.Seal
		src.Firmware = seal.Firmware
		if remote {
			files, err := cloneIncoming(s, op, step.Request, seal)
			if err != nil {
				return failClone(ctx, s, from, step, err.Error())
			}
			receipts, err := diskTransferReceipts(s, cloneTransferID(op))
			if err != nil && !errors.Is(err, errDiskTransferUnknown) {
				return attention(err.Error())
			}
			for _, f := range files {
				if receipts[f.Index] == "" {
					return failClone(ctx, s, from, step, "the copy did not arrive whole on this host")
				}
			}
			// A restart deactivates the volumes received; this host holds them again to read them.
			if err := withDiskTransferAcquisition(s, cloneTransferID(op), func(acquire vmhost.Acquisition) error {
				for _, f := range files {
					if f.VirtualBytes > 0 {
						if err := diskTransferTakeVolume(ctx, acquire, f.Target, uint64(f.VirtualBytes)); err != nil {
							return err
						}
					}
				}
				return nil
			}); err != nil {
				return attention("the copy received on this host cannot be read yet: " + err.Error())
			}
			// Each disk's chain was received head first, one disk after another.
			head := 0
			for _, chain := range seal.Disks {
				src.Images = append(src.Images, files[head].Target)
				head += len(chain)
			}
		} else {
			for _, chain := range seal.Disks {
				src.Images = append(src.Images, chain[0].Path)
			}
		}
		claim, err := claimClone(ctx, s, engine, from, step)
		if errors.As(err, new(clusterVMPlacementRefusal)) {
			return failClone(ctx, s, from, step, err.Error())
		} else if err != nil {
			return attention(err.Error())
		}
		if !remote {
			if err := holdCloneSource(engine, ctx, seal.Source.ID); err != nil {
				return attention(err.Error())
			}
		}
		out, err = restoreWrite(engine, ctx, engineOp, claim.Spec, src)
		if !remote {
			releaseCloneSource(engine, ctx, seal.Source.ID)
		}
		if err == nil && len(claim.Bridges) != 0 {
			err = claim.checkBridges(ctx, s, engine, "define", step.Request.NetworkIDs != nil)
			out.Spec.NICs, out.CloneBridges = claim.Spec.NICs, claim.Bridges
		}
		if err == nil {
			err = restoreDefine(engine, ctx, engineOp, out, false)
		}
		if err != nil {
			if _, saved, _ := restoredOutputs(engine, engineOp); saved || ctx.Err() != nil {
				return attention(err.Error())
			}
			return failClone(ctx, s, from, step, err.Error())
		}
	}
	if err := confirmClusterVMCreation(ctx, s, out.Spec); err != nil {
		return attention("the copy is defined on this host; the cluster master still has to record it in its storage's recovery record: " + err.Error())
	}
	if err := discardClone(ctx, s, op, from, &step.Request, false); err != nil {
		return attention("the copy is registered; what it was written from is not removed yet: " + err.Error())
	}
	var source protocol.VMCreateSpec
	if step.Seal != nil {
		source = step.Seal.Source
	}
	return cloneReply{Status: "succeeded", Error: cloneLeftOutNote(source.NICs, step.Request.NetworkIDs, out.Spec.NICs)}
}

// failClone fails a clone on the host it goes to: it removes what the clone left there and keeps
// only the outcome (failed.json) for the host that sends it, which removes that with its abort.
func failClone(ctx context.Context, s *Store, from string, step cloneStep, message string) cloneReply {
	dir := cloneStagingDir(s, step.OperationID)
	err := discardClone(ctx, s, step.OperationID, from, &step.Request, true)
	if err == nil {
		err = writeCloneJSON(s, dir, "sender.json", from)
	}
	if err == nil {
		err = writeCloneJSON(s, dir, "failed.json", message)
	}
	if err != nil {
		return cloneReply{Status: "needs_attention", Error: message + "; what the clone left on this host is not removed yet: " + err.Error()}
	}
	return cloneReply{Status: "failed", Error: message}
}

// discardClone removes what a clone left on the host that registers it, unless the copy is defined
// there: its outputs, the chain received from the source's host and its folder with its claim. A
// failed clone withdraws its claim from the other hosts; a registered one's stays with them until
// their records show the new VM (restoreClaimRefusal), so no VM created meanwhile takes its name
// or addresses. When the claim cannot be read, req, the request of the step that discards the clone,
// names the new VM instead. Without one nothing proves which files are the clone's, so they stay.
func discardClone(ctx context.Context, s *Store, op, from string, req *protocol.SnapshotCloneRequest, failed bool) error {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	engineOp, dir := cloneEngineOp(s, from, op), cloneStagingDir(s, op)
	var claim cloneClaim
	claimed, err := readDiskTransferJSON(filepath.Join(dir, "claim.json"), &claim)
	if err != nil {
		if claimed = req != nil; claimed {
			claim.Spec = cloneOutputsSpec(s, *req)
		} else if errors.As(err, new(*fs.PathError)) {
			return err // it may be readable at the next sweep, and it names the copy's files
		} else {
			log.Printf("clone %s: its record on this host was damaged and is removed; any files of the unfinished copy stay in their storage", op)
		}
	}
	if _, defined, err := restoredOutputs(engine, engineOp); err != nil {
		return err
	} else if claimed && !defined {
		if err := engine.RestoreDiscard(ctx, engineOp, claim.Spec); err != nil {
			return err
		}
	}
	if from != s.State.HostID {
		if err := abortDiskTransferReceive(s, cloneTransferID(op)); err != nil {
			return err
		}
	}
	// A member report that read the VM list before definition must still
	// see the claim when it reads the clone list at the end of the report.
	s.memberInventoryMu.Lock()
	restoreAdmissionMu.Lock()
	err = os.RemoveAll(dir)
	restoreAdmissionMu.Unlock()
	s.memberInventoryMu.Unlock()
	if err != nil {
		return err
	}
	forgetRestoreClaim(s, op)
	if claimed && failed {
		withdrawRestoreClaim(ctx, s, claim.Spec, op)
	}
	if claimed {
		requestClusterVMInventory(s)
	}
	return nil
}

// cloneOutputsSpec names everything a clone of req can have written on this host: the most disks a
// VM has, and its firmware state. Each output's name carries the clone's operation as well as the
// new VM's ID, so no other VM's file matches, and one that was never written is not there.
func cloneOutputsSpec(s *Store, req protocol.SnapshotCloneRequest) protocol.VMCreateSpec {
	return protocol.VMCreateSpec{ID: req.NewVMID, Name: req.NewVMName, ClusterID: s.State.ClusterID, HostID: s.State.HostID,
		Disks: slices.Repeat([]protocol.VMDisk{{StorageID: req.StorageID}}, protocol.MaxVMDisks), Boot: protocol.VMBoot{Firmware: "uefi", TPM: protocol.TPM20}}
}

// cloneAbandoned reports whether no host finishes the clone of op here: the host that sends it has
// left the cluster, or the record of that host is damaged or gone, and then from is "".
func cloneAbandoned(s *Store, membership protocol.ClusterMembership, op string) (from string, abandoned bool) {
	dir := cloneStagingDir(s, op)
	found, err := readDiskTransferJSON(filepath.Join(dir, "sender.json"), &from)
	switch {
	case err != nil:
		return "", !errors.As(err, new(*fs.PathError))
	case !found:
		return "", exists(filepath.Join(dir, "claim.json"))
	}
	return from, !restoreHostCurrent(membership, from)
}

// sweepClones removes what clones no host finishes left on this host (cloneAbandoned). It runs as
// one of the clone's steps, so it never overlaps another. A clone whose sender is unknown is
// removed as each member's: outputs are named after the sender too, so only its own match.
func sweepClones(ctx context.Context, s *Store) {
	membership, err := Membership(s)
	if err != nil {
		return
	}
	entries, _ := os.ReadDir(cloneStagingBaseDir(s))
	for _, entry := range entries {
		op := entry.Name()
		if _, abandoned := cloneAbandoned(s, membership, op); !abandoned {
			continue
		}
		cloneRegistrations.Lock()
		key := cloneRegistrationKey(s, op)
		var sweep *cloneRegistration
		if cloneRegistrations.m[key] == nil {
			sweep = startCloneRegistration(key, "sweep", func() cloneReply {
				from, abandoned := cloneAbandoned(s, membership, op)
				if !abandoned {
					return cloneReply{Status: "absent"}
				}
				var err error
				if from == "" {
					err = discardCloneOutputs(ctx, s, membership, op)
				}
				if err == nil {
					err = discardClone(ctx, s, op, from, nil, true)
				}
				if err != nil {
					log.Printf("clone %s: what it left on this host is not removed yet: %v", op, err)
				}
				return cloneReply{Status: "absent"}
			})
		}
		cloneRegistrations.Unlock()
		if sweep != nil {
			<-sweep.done
		}
	}
}

// discardCloneOutputs removes the files a clone from any member wrote on this host, if its claim
// can be read and no copy is defined.
func discardCloneOutputs(ctx context.Context, s *Store, membership protocol.ClusterMembership, op string) error {
	var claim cloneClaim
	if claimed, err := readDiskTransferJSON(filepath.Join(cloneStagingDir(s, op), "claim.json"), &claim); !claimed || err != nil {
		return nil
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	for _, member := range membership.Members {
		engineOp := cloneEngineOp(s, member.HostID, op)
		if _, defined, err := restoredOutputs(engine, engineOp); err != nil {
			return err
		} else if defined {
			continue
		}
		if err := engine.RestoreDiscard(ctx, engineOp, claim.Spec); err != nil {
			return err
		}
	}
	return nil
}

const clusterClonePath = "/api/v1/cluster/clone"

// cloneRefusal is a step the host a clone goes to refused outright (400 or 403): asking again
// cannot change the answer.
type cloneRefusal struct{ error }

// postCloneStep posts a step to the host a clone goes to over the cluster peer channel.
func postCloneStep(ctx context.Context, s *Store, member protocol.ClusterMember, step cloneStep) (cloneReply, error) {
	var reply cloneReply
	if member.PeerOrigin == "" {
		return reply, errors.New("the host has no peer address yet")
	}
	client, err := clusterTransferClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return reply, err
	}
	defer client.CloseIdleConnections()
	// The host answers within cloneRegisterWait, longer than the client's own bound.
	client.Timeout = 0
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	body, err := json.Marshal(step)
	if err != nil {
		return reply, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterClonePath, strings.NewReader(string(body)))
	if err != nil {
		return reply, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return reply, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		err = errors.New(strings.TrimSpace(string(message)))
		if response.StatusCode == http.StatusBadRequest || response.StatusCode == http.StatusForbidden {
			err = cloneRefusal{err}
		}
		return reply, err
	}
	if err = json.NewDecoder(io.LimitReader(response.Body, 1<<16)).Decode(&reply); err == nil && reply.Status == "" {
		err = errors.New("the host gave no answer")
	}
	return reply, err
}

// cloneRegistrations are the steps this host runs for clones, one per clone at a time, by state
// directory and operation: a repeat of a step that is running waits for it instead
// of starting another, and any other step is refused meanwhile. A step is forgotten as it ends: a
// later one goes on from what is durable, so a registration only observes a finished one.
var cloneRegistrations = struct {
	sync.Mutex
	m map[string]*cloneRegistration
}{m: map[string]*cloneRegistration{}}

type cloneRegistration struct {
	step  string
	done  chan struct{}
	reply cloneReply
}

func cloneRegistrationKey(s *Store, op string) string {
	return s.dir + "\x00" + op
}

// startCloneRegistration runs work in the background as step of the clone of key. The caller holds
// cloneRegistrations and found none running.
func startCloneRegistration(key, step string, work func() cloneReply) *cloneRegistration {
	registration := &cloneRegistration{step: step, done: make(chan struct{})}
	cloneRegistrations.m[key] = registration
	go func() {
		reply := work()
		cloneRegistrations.Lock()
		registration.reply = reply
		delete(cloneRegistrations.m, key)
		cloneRegistrations.Unlock()
		close(registration.done)
	}()
	return registration
}

// takeCloneStep takes one step of a clone on the host it goes to; from is the host that sends it. A
// clone that failed here answers its failure until the sender aborts it. The step outlives the
// request: it waits for it at most cloneRegisterWait and answers running meanwhile, and the sender
// asks again.
func takeCloneStep(ctx context.Context, s *Store, from string, step cloneStep) cloneReply {
	var failure string
	if failed, err := readDiskTransferJSON(filepath.Join(cloneStagingDir(s, step.OperationID), "failed.json"), &failure); step.Step != "abort" && (failed || err != nil) {
		if errors.As(err, new(*fs.PathError)) {
			return cloneReply{Status: "needs_attention", Error: "this host cannot read what it saved for the clone; Core tries again"}
		} else if err != nil {
			failure = "the clone failed on host " + s.State.HostID
		}
		return cloneReply{Status: "failed", Error: failure}
	}
	key := cloneRegistrationKey(s, step.OperationID)
	cloneRegistrations.Lock()
	running := cloneRegistrations.m[key]
	if running == nil {
		running = startCloneRegistration(key, step.Step, func() cloneReply {
			if step.Step == "register" {
				return registerClone(context.Background(), s, from, step)
			}
			return answerCloneStep(context.Background(), s, from, step)
		})
	}
	cloneRegistrations.Unlock()
	if running.step != step.Step {
		return cloneReply{Status: "needs_attention", Error: "another step of the clone is running on host " + s.State.HostID + "; Core asks again"}
	}
	select {
	case <-running.done:
		return running.reply
	case <-time.After(cloneRegisterWait):
	case <-ctx.Done():
	}
	return cloneReply{Status: "running"}
}

// serveCloneStep answers a step of a clone another host of the cluster sends here. Only the host
// that reserved the copy here may take the clone's later steps. Once the clone has left nothing
// here, a registration is only observed, and an abort has nothing to do.
func serveCloneStep(s *Store, w http.ResponseWriter, r *http.Request) {
	member, err := authenticateClusterMember(s, r)
	if err != nil {
		http.Error(w, "clone peer rejected", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var step cloneStep
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&step) != nil || !protocol.ValidSnapshotOperationID(step.OperationID) || step.Request.Valid() != nil ||
		step.Request.HostID != s.State.HostID || member.HostID == s.State.HostID || !slices.Contains([]string{"reserve", "register", "abort"}, step.Step) || step.Seal == nil && step.Step == "reserve" {
		http.Error(w, "invalid clone step", http.StatusBadRequest)
		return
	}
	known, err := cloneSender(s, step.OperationID, member.HostID, step.Step == "reserve")
	var reply cloneReply
	switch {
	case errors.Is(err, errCloneNotSender):
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	case err != nil:
		reply = cloneReply{Status: "needs_attention", Error: err.Error()}
	case !known && step.Step == "abort":
		reply = cloneReply{Status: "ok"}
	default:
		if !known {
			step.Seal = nil
		}
		reply = takeCloneStep(r.Context(), s, member.HostID, step)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}
