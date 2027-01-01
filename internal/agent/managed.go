// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"sort"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"path/filepath"
	"reflect"
	"slices"

	"strings"
	"sync/atomic"
	"time"
)

func managedCommand(kind string) bool {
	switch kind {
	case "bond-create", "bond-update", "bond-remove", "bond-network-create", "bond-network-resume", "bond-network-cancel":
		return true
	case "storage-register", "storage-update", "storage-recheck", "storage-detach", "storage-credential-retire", "storage-zfs-provision", "storage-zfs-replace", "network-register", "network-remove", "network-update", "network-map", "media-remove", "iso-import", "vm-create", "vm-update", "snapshot-create", "snapshot-revert", "snapshot-delete", "snapshot-metadata", "snapshot-clone", "snapshot-policy-upsert", "snapshot-policy-pause", "snapshot-policy-delete", "backup-now", "backup-restore-as-new", "backup-restore-replace", "app-backup-now", "app-restore-replace", "app-restore-recreate", "backup-repository-register", "backup-repository-test", "backup-repository-forget", "backup-orphan-cleanup", "backup-policy-upsert", "backup-policy-pause", "backup-policy-delete", "backup-policy-run-now", "backup-protect", "backup-repository-refresh", "vm-power", "vm-delete", "vm-media", "vm-disk-detach", "vm-disk-migrate", "vm-disk-attach", "vm-release-retained", "cluster-member-join", "cluster-storage-reconcile", "cluster-join", "cluster-maintenance", "cluster-transfer", "cluster-promote", "cluster-update", "cluster-migrate", "cluster-snapshot-settle", "management-network", "cluster-controller-handover", "cluster-rename", "cluster-ha", "cluster-ha-approval", "cluster-tag-colour":
		return true
	case "apps-host", "app-install", "app-update", "app-power", "app-remove", "app-clear-kept", "app-move", "app-rebalance", "app-reinstall", "apps-registry", "apps-registry-remove", "apps-swarm-network-create", "apps-swarm-network-remove":
		return true
	case "host-image-update", "storage-import-vms":
		return true
	case "cluster-recover":
		return true
	case "cluster-evacuate", "cluster-host-power":
		return true
	case protocol.CrossSiteKindMigrate, protocol.CrossSiteKindCancel, protocol.CrossSiteKindCleanup:
		return true
	case "host-system-disk-replace":
		return true
	}
	return false
}

// Media stays on the enrolled, hostname-verified Controller connection. Neither
// command payloads nor HTTP redirects may choose another download destination.
func mediaFetcher(s State) func(context.Context, string) (io.ReadCloser, error) {
	return func(ctx context.Context, id string) (io.ReadCloser, error) {
		if id == "" || strings.ContainsAny(id, "/\\?#%") {
			return nil, errors.New("invalid media identity")
		}
		c, err := client(s, true)
		if err != nil {
			return nil, err
		}
		c.Timeout = 2 * time.Hour
		c.Transport.(*http.Transport).ResponseHeaderTimeout = 15 * time.Second
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(s.Controller, "/")+"/api/v1/agent/media/"+url.PathEscape(id), nil)
		if err != nil {
			c.CloseIdleConnections()
			return nil, err
		}
		resp, err := c.Do(req)
		if err != nil {
			c.CloseIdleConnections()
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			c.CloseIdleConnections()
			return nil, fmt.Errorf("controller rejected media download (HTTP %d)", resp.StatusCode)
		}
		return &mediaBody{ReadCloser: resp.Body, client: c}, nil
	}
}

type mediaBody struct {
	io.ReadCloser
	client *http.Client
}

func (b *mediaBody) Close() error {
	err := b.ReadCloser.Close()
	b.client.CloseIdleConnections()
	return err
}

// startBundledSeed runs seed in the background unless a previous seed is still running.
func startBundledSeed(running *atomic.Bool, seed func()) {
	if !running.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer running.Store(false)
		seed()
	}()
}

type managedCompletion struct {
	result     protocol.Result
	err        error
	background bool
}

// defaultsInterval is how often the worker retries default storage/network registration
// (including when the default storage directory was missing at enroll) and looks for new uplinks.
const defaultsInterval = time.Minute

// managedTickInterval is the managed worker's tick; a variable for tests.
var managedTickInterval = defaultsInterval

// workerStore is the managed command worker's Store for this host. The host's storage monitor
// answers its ISO lookups, so a hung share never stalls the worker.
func workerStore(dir string, identity State) *Store {
	s := &Store{dir: dir, State: identity}
	s.storageMonitor.Store(vmhost.HostMonitor())
	return s
}

// managedWorker leaves Store writes, including dispatch and completion, to the heartbeat
// loop so slow disk work and downloads cannot delay reports or race identity writes.
// The host registers default storage and untagged networks at startup and on bridge
// or port changes. The Controller mirrors the resulting journal.
func managedWorker(ctx context.Context, dir string, identity State, commands <-chan protocol.Command, completed chan<- managedCompletion) {
	engine := vmhost.NewManaged(filepath.Join(dir, vmhost.JournalDir))
	var seeding atomic.Bool
	var resumingPrivateAdmissions atomic.Bool
	// A live VM migration runs in the background on the master; its result reaches the
	// operation through this loop, after the command's own running answer.
	migrated := make(chan protocol.Result)
	transferred := func(result protocol.Result) {
		select {
		case migrated <- result:
		case <-ctx.Done():
		}
	}
	defaults := func() {
		nics, err := HostNICs()
		if err != nil {
			log.Printf("default resources: %v", err)
			return
		}
		// Call every tick: RegisterDefaults is idempotent once journals hold the path or
		// bridge, and must retry when the default storage directory appears after enroll.
		if err := engine.RegisterDefaults(ctx, cmp.Or(identity.ClusterID, identity.HostID), identity.HostID, nics); err != nil {
			log.Printf("default resources: %v", err)
			return
		}
		// Retry unpublished media each tick. Copy and hash off the command path,
		// then recheck the journal under the same operations lock as commands.
		startBundledSeed(&seeding, func() {
			if err := engine.SeedBundledMedia(ctx, cmp.Or(identity.ClusterID, identity.HostID), identity.HostID); err != nil && ctx.Err() == nil {
				log.Printf("bundled media: %v", err)
			}
		})
	}
	// A live move that failed while this host was down left its guest's snapshot metadata
	// detached; it is restored before this worker starts or snapshots that guest.
	attachDetachedSnapshots := func() {
		if err := engine.AttachDetachedSnapshotMetadata(ctx); err != nil {
			log.Printf("snapshot metadata a failed VM move detached is not restored yet: %v", err)
		}
	}
	defaults()
	ResumeSystemDiskReplace(ctx, dir)
	attachDetachedSnapshots()
	inventoryEnded := startClusterVMInventoryKicks(ctx, workerStore(dir, identity))
	// The worker returns only once its inventory loop has ended, so nothing it started still
	// writes this host's state.
	defer func() { <-inventoryEnded }()
	ticker := time.NewTicker(managedTickInterval)
	defer ticker.Stop()
	growthRetries := map[string]growthRetry{}
	usbTicker := time.NewTicker(2 * time.Second)
	defer usbTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-usbTicker.C:
			_ = engine.ReconcileUSB(ctx)
		case <-ticker.C:
			defaults()
			ResumeSystemDiskReplace(ctx, dir)
			attachDetachedSnapshots()
			memberStore := workerStore(dir, identity)
			// This worker also runs the host's VM tasks. While the inventory loop's last pass could
			// not reach the master, the passes below that ask the master wait for one that can.
			masterDown := lastClusterMasterUnreachable(memberStore) != nil
			startBundledSeed(&resumingPrivateAdmissions, func() {
				results, err := resumePrivateNetworkAdmissions(ctx, memberStore, engine)
				if err != nil && ctx.Err() == nil {
					log.Printf("private network admission recovery: %v", err)
				}
				for _, result := range results {
					select {
					case completed <- managedCompletion{result: result, background: true}:
					case <-ctx.Done():
						return
					}
				}
			})
			if results, err := completedBondCreates(memberStore); err == nil {
				for _, result := range results {
					select {
					case completed <- managedCompletion{result: result, background: true}:
					case <-ctx.Done():
						return
					}
				}
			}
			if results, err := CompletedBondNetworkResults(memberStore); err == nil {
				for _, result := range results {
					select {
					case completed <- managedCompletion{result: result, background: true}:
					case <-ctx.Done():
						return
					}
				}
			}
			if results, err := completedPrivateNetworkMaps(memberStore, engine); err == nil {
				for _, result := range results {
					select {
					case completed <- managedCompletion{result: result, background: true}:
					case <-ctx.Done():
						return
					}
				}
			}
			if !masterDown {
				if completion, resumed, err := resumePendingVMNormalization(ctx, memberStore, engine); err != nil {
					log.Printf("VM identity reservation recovery is waiting for Core authority")
				} else if resumed {
					select {
					case completed <- completion:
					case <-ctx.Done():
						return
					}
				}
			}
			// Cluster ZFS provisioning survives Controller loss. Resume only the
			// master-owned durable record; its provisioner re-adopts tagged pools
			// and skips successful hosts, so this cannot repeat a wipe.
			resumed, err := ResumeClusterZFSOperations(ctx, memberStore)
			if err != nil && ctx.Err() == nil {
				log.Printf("cluster ZFS provisioning did not complete: %v", err)
			}
			for _, result := range resumed {
				select {
				case completed <- managedCompletion{result: result, background: true}:
				case <-ctx.Done():
					return
				}
			}
			// Settle an unresolved remote-storage VM update from native observation on every
			// cluster host, single-host clusters included, before publishing: an applied revision
			// then reaches the master's commit through this round's inventory evidence.
			if _, err := Membership(memberStore); err == nil && !masterDown {
				if err := reconcileRemoteVMUpdate(ctx, memberStore, engine); err != nil {
					log.Printf("remote VM update reconciliation did not complete; inspect the Core journal")
				}
			}
			if !masterDown {
				finishInterruptedGrowths(ctx, memberStore, engine, growthRetries)
			}
			if completion, ready, err := reconcilePendingResourceRemoval(ctx, memberStore, engine); err != nil {
				log.Printf("cluster resource removal reconciliation is waiting for authority")
			} else if ready {
				select {
				case completed <- completion:
				case <-ctx.Done():
					return
				}
			}
			// The stop reports, the publication and the snapshot histories go to the master on the
			// inventory loop, so a master that does not answer never holds this worker.
			ReconcileClusterVMStopped(ctx, memberStore)
			requestClusterVMInventory(memberStore)
			_ = ReconcileClusterVMAutostart(ctx, memberStore)
			// Reconcile TLS setup without blocking stopped moves or native outcome recovery. A
			// member's certificate comes from its master.
			if !masterDown {
				for _, result := range reconcileManagedClusterVMMigrations(ctx, memberStore, transferred) {
					select {
					case completed <- managedCompletion{result: result, background: true}:
					case <-ctx.Done():
						return
					}
				}
			}
			// Cross-site moves are driven in the background, so a guest shutting down or a copy
			// never holds this worker.
			StartClusterCrossSiteTick(ctx, memberStore, transferred)
			// Retry NFS/SMB mounts that failed at boot on every host, including joined clusters.
			engine.StartRemoteMounts(ctx)
			// Joined clusters reconcile remote repositories through the master-owned desired
			// projection. Generic journal replay could otherwise bypass the peer mutation fence.
			storageCtx := ctx
			if membership, err := Membership(memberStore); err == nil {
				// Single-host clusters included: nothing else settles an interrupted create on
				// shared storage once its own task has given up.
				if !masterDown {
					if err := reconcileRemoteVMCreateStopped(ctx, memberStore, engine); err != nil {
						log.Printf("remote VM definition reconciliation did not complete; inspect the Core journal")
					}
				}
				if len(membership.Members) > 1 {
					continue
				}
				storageCtx = withClusterSanlockHostID(ctx, membership, identity.HostID)
			}
			if err := engine.ReconcileStorage(storageCtx); err != nil {
				// The retained Core journal carries the actionable detail; do not put
				// storage sources or credentials into the process log.
				log.Printf("storage reconciliation did not complete; inspect the Core journal")
			}
		case result := <-migrated:
			select {
			case completed <- managedCompletion{result: result, background: true}:
			case <-ctx.Done():
				return
			}
		case cmd := <-commands:
			result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
			var err error
			if lifecycleResult, handled, lifecycleErr := ExecuteClusterZFSLifecycle(ctx, &Store{dir: dir, State: identity}, cmd); handled {
				result = lifecycleResult
				err = lifecycleErr
			} else if cmd.Kind == "cluster-recover" && cmd.Cluster != nil && commandHost(cmd) == identity.HostID {
				// The master's guided VM recovery: a durable job it runs itself; this command only asks.
				result = ExecuteClusterRecovery(ctx, &Store{dir: dir, State: identity}, cmd)
			} else if cmd.Kind == "cluster-evacuate" && cmd.Cluster != nil && commandHost(cmd) == identity.HostID {
				// The master records the evacuation and its own tick moves the VMs; this command only asks.
				result = ExecuteClusterEvacuate(ctx, &Store{dir: dir, State: identity}, cmd)
			} else if cmd.Kind == "cluster-host-power" && commandHost(cmd) == identity.HostID {
				result = executeClusterHostPower(ctx, &Store{dir: dir, State: identity}, cmd)
			} else if (!clusterAddressedCommand(cmd.Kind) && commandHost(cmd) != identity.HostID) || identity.HostID == "" {
				result.Error = "This request was sent to the wrong host."
			} else {
				if cmd.Cluster != nil {
					if cmd.Kind == "cluster-maintenance" {
						// Master-owned drain intent: one durable membership field,
						// no native work, and a definite result either way.
						result = ExecuteClusterMaintenance(&Store{dir: dir, State: identity}, cmd)
					} else if cmd.Kind == "cluster-update" {
						// The master's own multi-step job: a durable record the coordinator
						// drives with no Controller connection; this command only asks.
						result = ExecuteClusterUpdate(ctx, &Store{dir: dir, State: identity}, cmd)
					} else if cmd.Kind == "cluster-promote" {
						// An operator-confirmed promotion, driven by the candidate itself:
						// the same durable, resumable machine, checked before it moves.
						result = ExecuteClusterPromotion(ctx, &Store{dir: dir, State: identity}, cmd)
					} else if cmd.Kind == "cluster-transfer" {
						// A planned master change or an eject: a durable, resumable Core
						// state machine. This worker executes one command at a time, so
						// no other authority write of this host is in flight while it
						// freezes.
						result = ExecuteClusterTransfer(ctx, &Store{dir: dir, State: identity}, cmd)
					} else if crossSiteKind(cmd.Kind) {
						// The source master's own durable cross-site move: it reports through the tick.
						result = ExecuteClusterCrossSite(ctx, &Store{dir: dir, State: identity}, cmd)
					} else if cmd.Kind == "cluster-migrate" {
						// The master's own durable move of one VM between hosts; a live
						// transfer reports through migrated.
						result = ExecuteClusterVMMigrate(ctx, &Store{dir: dir, State: identity}, cmd, transferred)
					} else if cmd.Kind == "cluster-snapshot-settle" {
						// The operator's outcome of an interrupted snapshot delete, recorded on
						// the master; Core's own refusal is the definite answer.
						result = ExecuteClusterSnapshotSettle(ctx, &Store{dir: dir, State: identity}, cmd)
					} else if cmd.Kind == "cluster-storage-reconcile" && cmd.Cluster.Action == "storage-reconcile" {
						memberStore := workerStore(dir, identity)
						var masterURL string
						masterURL, err = ClusterMasterURL(memberStore)
						if err == nil {
							err = ReconcileClusterStorage(ctx, memberStore, masterURL, cmd.Cluster.RepositoryID)
						}
					} else {
						err = vmhost.HandleClusterCommand(ctx, dir, identity.HostID, cmd)
					}
					// Maintenance, a transfer and a restart confirmation already produced
					// their own definite result; every other cluster command reports success
					// by returning no error.
					if err == nil && cmd.Kind != "cluster-maintenance" && cmd.Kind != "cluster-transfer" && cmd.Kind != "cluster-promote" && cmd.Kind != "cluster-update" && cmd.Kind != "cluster-migrate" && cmd.Kind != "cluster-snapshot-settle" && !crossSiteKind(cmd.Kind) {
						result = protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}
					}
				} else if cmd.Kind == protocol.ImageUpdateCommandKind {
					// Host-scoped and cluster-free: this host's own update engine owns the work and
					// the record; the result only says whether it accepted the request.
					result = ExecuteImageUpdate(ctx, cmd)
				} else if cmd.Kind == protocol.SystemDiskReplaceCommandKind {
					// Host-scoped and cluster-free: this host's own disks and its durable record of the
					// replacement, which goes on without this command or the Controller.
					result = ExecuteSystemDiskReplace(ctx, dir, cmd)
				} else if cmd.Kind == "cluster-rename" {
					result = ExecuteClusterRename(ctx, &Store{dir: dir, State: identity}, cmd)
				} else if cmd.Kind == "cluster-ha" {
					result = ExecuteClusterHA(ctx, &Store{dir: dir, State: identity}, cmd)
				} else if cmd.Kind == "cluster-ha-approval" {
					result = ExecuteClusterHAApproval(ctx, &Store{dir: dir, State: identity}, cmd)
				} else if cmd.Kind == "cluster-tag-colour" {
					result = ExecuteClusterTagColour(ctx, &Store{dir: dir, State: identity}, cmd)
				} else if slices.Contains(protocol.AppsCommandKinds, cmd.Kind) {
					// The master records the change; its applications reconciler does the work.
					result = ExecuteApps(ctx, &Store{dir: dir, State: identity}, cmd)
				} else if cmd.Kind == protocol.ControllerHandoverCommandKind {
					// The master records the handover and delivers it to members over the cluster peer channel.
					result = ExecuteControllerHandover(ctx, &Store{dir: dir, State: identity}, cmd)
				} else if cmd.Kind == "management-network" {
					// Host-scoped and cluster-free: this host's own /etc files and its
					// durable staged record, with no membership or storage fence.
					result = executeManagementNetworkWithStore(ctx, &Store{dir: dir, State: identity}, cmd)
				} else if cmd.Kind == "storage-zfs-provision" {
					result, err = ExecuteClusterZFSProvision(ctx, &Store{dir: dir, State: identity}, cmd)
				} else if cmd.Kind == "storage-zfs-replace" {
					result, err = ExecuteClusterZFSReplace(ctx, &Store{dir: dir, State: identity}, cmd)
				} else if cmd.Kind == "storage-import-vms" {
					// The master's import of VMs a repository's recovery manifest still holds.
					result = ExecuteStorageImportVMs(ctx, &Store{dir: dir, State: identity}, cmd)
				} else {
					memberStore := workerStore(dir, identity)
					// Core decides from its own journal how a media change is applied: on a
					// cluster-shared VM one that rewrites the durable definition becomes the
					// master-reserved vm-update transition, before any reservation,
					// admission or storage fence sees the command.
					cmd = ClusterVMMediaCommand(ctx, memberStore, cmd)
					result, err = runManagedVMCommand(ctx, engine, memberStore, cmd)
				}
			}
			select {
			case completed <- managedCompletion{result: result, err: err}:
			case <-ctx.Done():
				return
			}
		}
	}
}

func runManagedVMCommand(ctx context.Context, engine *vmhost.ManagedEngine, s *Store, cmd protocol.Command) (protocol.Result, error) {
	if cmd.Kind == "vm-disk-migrate" {
		tracked, stop := withBackupProgress(ctx, cmd.OperationID)
		defer stop()
		ctx = tracked
	}
	cmd, err := ClusterVMDiskCommand(ctx, s, cmd)
	if err != nil {
		return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: err.Error(), ObservedAt: time.Now().UTC()}, nil
	}
	// A stopped generic-CPU VM in a mixed-vendor cluster first receives the fixed
	// guest vendor through normal update admission. Its native journal owns this
	// internal substep, not a separate Controller task. An unsettled update holds
	// the parent start until Core reconciles it; a definite refusal leaves the
	// original CPU unchanged and the start can proceed.
	if pin, ok := ClusterVMCPUPin(ctx, s, cmd); ok {
		pinned, err := runManagedCommand(ctx, engine, s, pin)
		if err != nil || pinned.Status != "succeeded" && pinned.Status != "failed" {
			log.Printf("VM %s is not started: its CPU change is not confirmed: %s", pin.VM.ID, cmp.Or(pinned.Error, fmt.Sprint(err)))
			reason := ". Core will try again."
			if err == nil && ctx.Err() == nil && pinned.Error != "" {
				reason = ": " + pinned.Error
			}
			return protocol.Result{
				OperationID: cmd.OperationID, Status: "needs_attention", ObservedAt: time.Now().UTC(),
				Error: "The VM was not started because its CPU change is not confirmed yet" + reason,
			}, nil
		}
		if pinned.Status == "failed" {
			log.Printf("VM %s starts with its CPU unchanged: %s", pin.VM.ID, pinned.Error)
		}
	}
	return runManagedCommand(ctx, engine, s, cmd)
}

// runManagedCommand runs one VM, storage, network or media command through this host's cluster
// reservations, admissions and fences and then the managed engine. A refusal before the engine
// ran is a definite failed result with no error.
func runManagedCommand(ctx context.Context, engine *vmhost.ManagedEngine, memberStore *Store, cmd protocol.Command) (protocol.Result, error) {
	switch cmd.Kind {
	case "bond-network-create":
		return ExecuteBondNetworkCreate(ctx, memberStore, cmd)
	case "bond-network-resume":
		return ExecuteBondNetworkResume(ctx, memberStore, cmd)
	case "bond-network-cancel":
		if cmd.BondNetworkCancel == nil || cmd.BondNetworkCancel.OperationID != cmd.OperationID {
			return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: "This cancel request is not valid.", ObservedAt: time.Now().UTC()}, nil
		}
		return CancelBondNetwork(memberStore, *cmd.BondNetworkCancel)
	}
	if cmd.Kind == "bond-create" {
		return ExecuteBondCreate(ctx, memberStore, cmd)
	}
	if cmd.Kind == "bond-remove" {
		return ExecuteBondRemove(ctx, memberStore, cmd)
	}
	if cmd.Kind == "bond-update" {
		return ExecuteBondUpdate(ctx, memberStore, cmd)
	}
	if bondStorageConsumerCommand(cmd) {
		var release func()
		var guardErr error
		ctx, release, guardErr = vmhost.WithBondStorageConsumer(ctx, memberStore.dir)
		if guardErr != nil {
			return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: guardErr.Error(), ObservedAt: time.Now().UTC()}, nil
		}
		defer release()
	}
	identity := memberStore.State
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	privateReplay := false
	if cmd.Kind == "network-register" && cmd.Network != nil && cmd.Network.Kind == "private" {
		if request, journaled := engine.JournaledRequest(cmd.OperationID); journaled {
			if !reflect.DeepEqual(request, cmd) {
				result.Error = "This request reuses the ID of a different private network request."
				return result, nil
			}
			normalized, previous, exists, readErr := engine.PrivateNetworkRegistrationResult(cmd.OperationID)
			if readErr != nil {
				result.Status, result.Error = "needs_attention", readErr.Error()
				return result, readErr
			}
			if exists && (previous.Status == "succeeded" || previous.Status == "failed") {
				if previous.Status == "succeeded" {
					removed, err := engine.NetworkRemoved(normalized.Network.ID)
					if err == nil && !removed {
						var membership protocol.ClusterMembership
						membership, err = Membership(memberStore)
						if err == nil {
							err = checkPrivateNetworkAuthority(memberStore, membership, normalized, true)
						}
					}
					if err != nil {
						previous.Status, previous.Error = "needs_attention", "The private network is set up, but the cluster master has not confirmed it yet: "+err.Error()
					}
				}
				return previous, nil
			}
			privateReplay = exists
		}
	}
	refusal := settleVMDiskCache(engine, &cmd)
	if earlier, ok, err := engine.InterruptedUpdate(ctx, cmd); err != nil && !errors.Is(err, vmhost.ErrOperationIDReused) {
		// Task records Core cannot read say nothing about this change, which may have been made.
		log.Printf("VM change %s is not checked against the host's saved tasks: %v", cmd.OperationID, err)
		result.Status, result.Error = "needs_attention", "Nex Core could not read its saved tasks on this host. Check the host, then save the change again."
		return result, err
	} else if err != nil && refusal == nil {
		result.Error = err.Error()
		return result, nil
	} else if ok && refusal == nil {
		// The same change again: the cluster's record holds the VM for the interrupted one, so
		// that one is finished, and this request reports how it went.
		finished, err := runManagedCommand(vmhost.WithFinishUpdate(ctx, true), engine, memberStore, earlier)
		finished.OperationID = cmd.OperationID
		if err == nil && engine.UpdateSucceeded(earlier.OperationID) {
			// Made, now or by an earlier delivery; the master learns of it from this host's report.
			finished.Status, finished.Error = "succeeded", ""
		} else if err == nil {
			finished.Status, finished.Error = "failed", "The earlier change to this VM is not finished yet: "+finished.Error
		}
		return finished, err
	}
	if refusal == nil {
		refusal = clusterVMChangeRecordRefusal(ctx, memberStore, engine, cmd)
	}
	if err := refusal; err != nil {
		if !cmd.NormalizeNICs {
			// As for a refused admission below: a durable record lets the master release a
			// reservation this operation may hold from a reply it lost.
			_ = engine.RecordRefusal(ctx, cmd, err.Error())
		}
		result.Error = err.Error()
		return result, nil
	}
	originalVM := cmd
	if cmd.NormalizeNICs {
		if cmd.VM == nil || (cmd.Kind != "vm-create" && cmd.Kind != "vm-update") {
			result.Error = "Network adapter changes only apply when creating or editing a VM."
			return result, nil
		}
		if cmd.VM.HostID != identity.HostID || cmd.VM.ClusterID != identity.ClusterID {
			result.Error = "This VM request was sent to the wrong host or cluster."
			return result, nil
		}
		if refused, ok := engine.VMNormalizationRefusal(cmd); ok {
			return refused, nil
		}
		saved, err := engine.ReserveVMNormalization(ctx, cmd)
		if err != nil {
			result.Status, result.Error = "needs_attention", err.Error()
			return result, err
		}
		// This worker runs one command at a time, so a request saved just now has no earlier
		// attempt that could still reach the master.
		if saved {
			ctx = withClusterVMFirstAttempt(ctx)
		}
	} else if cmd.VM != nil && (cmd.Kind == "vm-create" || cmd.Kind == "vm-update") {
		var current protocol.VMCreateSpec
		if cmd.Kind == "vm-update" {
			current, _ = engine.VMDefinition(cmd.VM.ID)
		}
		if err := requireNormalizedNICAdmission(clusterVMRecord{Spec: current}, *cmd.VM, false); err != nil {
			result.Error = err.Error()
			return result, nil
		}
	}
	var err error
	var originalPrivate *protocol.Command
	membership, membershipErr := Membership(memberStore)
	if membershipErr != nil && commandReferencesRemoteStorage(ctx, memberStore, cmd) {
		err = errors.New("cluster membership is unavailable for remote storage operation")
	} else if membershipErr == nil && clusterMemberStorageRegistrationDenied(membership, identity.HostID, cmd.Storage) {
		err = errors.New("only the cluster master may register remote storage; wait for Core reconciliation")
	}
	var finishMutation func(bool, bool)
	var finishResourceMutation func(bool, bool)
	var finishVMExecution func(protocol.Result, error) error
	executed := false
	replayBlocked := false
	if err == nil {
		err = admitManagedSharedLVMRegistration(ctx, memberStore, membership, cmd)
	}
	if err == nil {
		// One guard for every Controller-driven cluster registry change this
		// host performs. VM commands are deliberately absent: they are
		// guarded inside the durable ownership record instead, so a stop,
		// a shutdown or a force-stop is never blocked by a master change.
		err = clusterRegistryCommandWritable(memberStore, cmd)
	}
	if err == nil && cmd.Kind == "network-register" && cmd.Network != nil {
		err = registrationUplinkRefusal(memberStore, *cmd.Network)
	}
	if err == nil && cmd.Kind == "network-register" && cmd.Network != nil && cmd.Network.Kind == "private" {
		original := cmd
		if membershipErr != nil {
			err = errors.New("cluster membership is unavailable for private network admission")
		} else {
			cmd, err = admitPrivateNetwork(ctx, memberStore, membership, cmd)
			if err == nil {
				originalPrivate = &original
			}
			if errors.Is(err, errPrivateAdmissionPending) {
				result.Status = "needs_attention"
			}
		}
	}
	if err == nil {
		finishMutation, err = BeginClusterStorageMutation(ctx, memberStore, cmd)
	}
	if err == nil {
		finishResourceMutation, err = BeginClusterResourceRemoval(ctx, memberStore, cmd)
	}
	if err == nil {
		err = cancelUnappliedPrivateNetwork(ctx, memberStore, engine, cmd)
	}
	ctx = withMasterlessAdmission(ctx)
	if err == nil && cmd.NormalizeNICs {
		cmd, finishVMExecution, err = AdmitClusterVMExecutionNormalized(ctx, memberStore, cmd)
	} else if err == nil {
		finishVMExecution, err = AdmitClusterVMExecution(ctx, memberStore, cmd)
	}
	executionCtx := vmhost.WithPrivateNetworkBondGuard(ctx, engine, currentPrivateBondAdmission(memberStore, identity.HostID))
	if err == nil {
		executionCtx, err = clusterVMCommandExecutionContext(executionCtx, memberStore, cmd)
	}
	if err == nil && membershipErr == nil && cmd.Storage != nil && protocol.IsSharedLVM(*cmd.Storage) {
		executionCtx = withClusterSanlockHostID(executionCtx, membership, identity.HostID)
	}
	if err == nil && cmd.StorageImport != nil && cmd.Storage != nil && clusterRecoveryHostRepository(*cmd.Storage) {
		executionCtx = vmhost.WithStorageImportClaim(executionCtx, storageImportClaim(memberStore, cmd.StorageImport.FormerHostPoweredOff))
	}
	if err == nil && cmd.Kind == "snapshot-metadata" {
		executed = true
		result, err = executeSnapshotMetadata(executionCtx, memberStore, cmd)
	}
	if err != nil && originalVM.NormalizeNICs {
		var refusal nicAdmissionRefusal
		if !errors.As(err, &refusal) && engine.VMNormalizationPending(originalVM.OperationID) {
			err = confirmNICAdmissionRefusal(ctx, memberStore, originalVM, err)
		}
		if errors.As(err, &refusal) {
			var finishErr error
			result, finishErr = engine.RejectVMNormalization(ctx, originalVM, refusal.receipt.Reason)
			if finishErr != nil {
				result = protocol.Result{OperationID: originalVM.OperationID, Status: "needs_attention", Error: finishErr.Error(), ObservedAt: time.Now().UTC()}
			}
			err, replayBlocked = finishErr, true
		}
	}
	// A redelivered exact definition command may already have a durable
	// pending or terminal journal entry. Do not turn a fresh placement or
	// storage-lease refusal into a new definite failure, but do not
	// call Engine.Execute with a bare context: that could reconcile a
	// native mutation without the cluster admission it still requires.
	if err != nil && (cmd.Kind == "vm-create" || cmd.Kind == "vm-update") {
		if journaled, ok := engine.JournaledRequest(cmd.OperationID); ok && reflect.DeepEqual(journaled, originalVM) {
			result.Status, result.Error = "needs_attention", err.Error()
			replayBlocked, err = true, nil
		} else if !ok && !cmd.NormalizeNICs {
			// The master may have reserved this operation before its reply was
			// lost. Journal the refusal so the next inventory proves it failed
			// unapplied and the master releases that reservation.
			_ = engine.RecordRefusal(ctx, cmd, err.Error())
		}
	}
	if err != nil && privateReplay {
		result.Status, result.Error = "needs_attention", err.Error()
		replayBlocked, err = true, nil
	}
	if err == nil && !replayBlocked && cmd.Kind != "snapshot-metadata" {
		executed = true
		if originalPrivate != nil {
			result, err = engine.ExecuteNormalized(executionCtx, *originalPrivate, cmd, mediaFetcher(identity))
			if err == nil && result.Status == "succeeded" {
				if confirmErr := confirmPrivateNetworkAuthority(ctx, memberStore, membership, cmd, true); confirmErr != nil {
					result.Status, result.Error = "needs_attention", "The private network is set up, but the cluster master has not confirmed it yet: "+confirmErr.Error()
				}
			}
		} else if cmd.NormalizeNICs {
			result, err = engine.ExecuteNormalized(executionCtx, originalVM, cmd, mediaFetcher(identity))
		} else {
			result, err = engine.Execute(executionCtx, cmd, mediaFetcher(identity))
		}
		if err == nil && result.Status == "succeeded" && cmd.Kind == "network-map" && cmd.ResourceLifecycle != nil && cmd.ResourceLifecycle.PrivateBinding != nil && !privateMapCompletionReady(memberStore, engine, cmd.OperationID) {
			result.Status, result.Error = "needs_attention", "The private network is added. Waiting for the hosts to apply it and for the cluster master to test the paths."
		}
		if err == nil && result.Status == "succeeded" && cmd.StorageImport != nil {
			// The imported repository's manifest names VMs this cluster has no
			// record of yet; the manifest pass marks and imports them.
			requestClusterStorageManifests(memberStore)
		}
		// A removal clears the monitor's cache itself.
		if cmd.Kind == "iso-import" && cmd.Media != nil {
			vmhost.InvalidateHostMedia(cmd.Media.StorageID)
		}
	}
	if finishVMExecution != nil && !replayBlocked {
		if finishErr := finishVMExecution(result, err); finishErr != nil && err == nil {
			// The host-side journal may prove a local mutation or a
			// local failure, but the master did not confirm the matching
			// durable owner transition. Keep every such ambiguity visible
			// and fail closed rather than leaving a stuck reservation
			// hidden behind a terminal native result. A change this host has not
			// finished has nothing to confirm yet: its own reason stays.
			if result.Status != "needs_attention" || result.Error == "" {
				result.Status, result.Error = "needs_attention", finishErr.Error()
			}
		}
	} else if finishVMExecution != nil && cmd.Kind == "vm-create" {
		// The start this admission permitted did not run, and the next attempt gets a permit of its own.
		_ = vmhost.RemoveClusterVMStartPermit(memberStore.dir, cmd.VM.ID)
	}
	if cmd.Kind == "vm-create" || cmd.Kind == "vm-update" {
		// A local create or change holds its name and MACs against restores only while it runs,
		// however it ended, a blocked replay included.
		releaseLocalVMAdmission(memberStore, cmd.OperationID)
	}
	if finishMutation != nil && !replayBlocked {
		finishMutation(err == nil && (result.Status == "succeeded" || result.Status == "failed"), err == nil && result.Status == "succeeded")
	}
	if finishResourceMutation != nil && !replayBlocked {
		finishResourceMutation(executed, !executed || (err == nil && (result.Status == "succeeded" || result.Status == "failed")))
	}
	if !executed && err != nil {
		// Admission/fence refusal occurs before any Engine side effect or
		// journal mutation; report it as a definite failed command.
		result.Error, err = err.Error(), nil
	}
	return result, err
}

var pendingVMNormalizationCursor atomic.Uint64

func resumePendingVMNormalization(ctx context.Context, s *Store, engine *vmhost.ManagedEngine) (managedCompletion, bool, error) {
	commands, err := engine.PendingVMNormalizations()
	if err != nil || len(commands) == 0 {
		return managedCompletion{}, false, err
	}
	command := commands[(pendingVMNormalizationCursor.Add(1)-1)%uint64(len(commands))]
	if command.VM == nil || command.VM.HostID != s.State.HostID || command.VM.ClusterID != s.State.ClusterID {
		return managedCompletion{}, false, errors.New("pending VM identity request does not belong to this host and cluster")
	}
	result, err := runManagedCommand(ctx, engine, s, command)
	return managedCompletion{result: result, err: err, background: true}, true, nil
}

func reconcileManagedClusterVMMigrations(ctx context.Context, s *Store, transferred func(protocol.Result)) []protocol.Result {
	if err := EnsureClusterLibvirtTLS(ctx, s); err != nil {
		log.Printf("libvirt TLS for VM migration is not ready: %v", err)
	}
	return ReconcileClusterVMMigrations(ctx, s, transferred)
}

// Worker commands come from the Controller, not the authenticated member pull path.
// That path imports the master's generated identity directly through the engine.
func admitManagedSharedLVMRegistration(ctx context.Context, s *Store, membership protocol.ClusterMembership, cmd protocol.Command) error {
	if cmd.Kind != "storage-register" || cmd.Storage == nil || !protocol.IsSharedLVM(*cmd.Storage) {
		return nil
	}
	if membership.ClusterID != s.State.ClusterID || membership.MasterHostID != s.State.HostID || cmd.Storage.ClusterID != membership.ClusterID {
		return errors.New("shared LVM registration requires the cluster master")
	}
	if cmd.StorageInitialization == nil && cmd.StorageImport == nil {
		return errors.New("shared LVM iSCSI storage is created only by initializing a selected LUN or importing the volume group on it")
	}
	if err := protocol.ValidateStorageRegistrationRequest(*cmd.Storage, cmd.StorageInitialization, cmd.StorageImport); err != nil {
		return err
	}
	self, ok := clusterMemberByID(membership, s.State.HostID)
	if !ok || self.Status != "ready" || self.SanlockHostID == 0 || self.SanlockHostID > protocol.ClusterSanlockMaxHostID {
		return errors.New("shared LVM registration requires this host's ready cluster sanlock identity")
	}
	if !storageISCSIInspectionAvailable(ctx) || !sharedLVMAvailable() {
		return errors.New("shared LVM registration requires iSCSI initialization and shared LVM capabilities")
	}
	if cmd.Storage.Source.ISCSI.Multipath() && !multipathAvailable() {
		return errors.New("this host's multipath tools are unavailable")
	}
	return nil
}

// reconcilePendingResourceRemoval resumes one exact Core journal entry after a
// restart or lost reply. A fresh master check and replica acknowledgement happen
// before Engine.Execute can replay native effects; ambiguous outcomes keep the
// replicated marker and the managed journal for another pass.
func reconcilePendingResourceRemoval(ctx context.Context, s *Store, engine *vmhost.ManagedEngine) (managedCompletion, bool, error) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return managedCompletion{}, false, nil
	}
	pending, err := engine.PendingResourceRemoval(ctx, s.State.ClusterID, s.State.HostID)
	if err != nil {
		return managedCompletion{}, false, err
	}
	if pending != nil {
		if bondStorageConsumerCommand(pending.Command) {
			var release func()
			ctx, release, err = vmhost.WithBondStorageConsumer(ctx, s.dir)
			if err != nil {
				return managedCompletion{}, false, err
			}
			defer release()
		}
		if err = validateLocalResourceRemovalOwner(s, membership, pending.Command); err != nil {
			return managedCompletion{}, false, err
		}
		finish, beginErr := BeginClusterResourceRemoval(ctx, s, pending.Command)
		if beginErr != nil {
			return managedCompletion{}, false, beginErr
		}
		result, executeErr := engine.Execute(ctx, pending.Command, mediaFetcher(s.State))
		definitive := executeErr == nil && (result.Status == "succeeded" || result.Status == "failed")
		finish(true, definitive)
		return managedCompletion{result: result, err: executeErr, background: true}, true, nil
	}

	// A process can exit after Engine.Execute durably records a terminal result
	// but before the cluster marker is cleared. Inspect only operations named by an
	// exact persisted marker; terminal journal history without a marker is inert.
	clusterStorageMu.Lock()
	storage, storageErr := loadClusterStorage(s)
	clusterStorageMu.Unlock()
	if storageErr != nil {
		return managedCompletion{}, false, storageErr
	}
	keys := make([]string, 0, len(storage.Mutations))
	for key := range storage.Mutations {
		if strings.HasPrefix(key, clusterResourceMutationPrefix) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		operationID := storage.Mutations[key]
		if command, ok := engine.JournaledCommand(operationID); ok && command.Kind == "network-map" && command.ResourceLifecycle != nil && command.ResourceLifecycle.PrivateBinding != nil {
			request := command.ResourceLifecycle
			if request.Resource != "network" || request.Action != "map" || request.ClusterID != membership.ClusterID || request.ClusterID != s.State.ClusterID || request.HostID != s.State.HostID || key != clusterResourceMutationKey("network", request.ResourceID) {
				return managedCompletion{}, false, errors.New("private network map marker does not match its local journal")
			}
			result, failed, failureErr := engine.PrivateNetworkMapFailure(request.ResourceID, operationID)
			if failureErr != nil {
				return managedCompletion{}, false, failureErr
			}
			if !failed {
				continue
			}
			if err = settleTerminalClusterResourceMutation(s, key, operationID); err != nil {
				return managedCompletion{}, false, err
			}
			return managedCompletion{result: result, background: true}, true, nil
		}
		outcome, outcomeErr := engine.ResourceRemovalOutcome(ctx, operationID)
		if outcomeErr != nil {
			return managedCompletion{}, false, outcomeErr
		}
		if outcome == nil {
			continue
		}
		if err = validateLocalResourceRemovalOwner(s, membership, outcome.Command); err != nil {
			return managedCompletion{}, false, err
		}
		request := outcome.Command.ResourceLifecycle
		if key != clusterResourceMutationKey(request.Resource, request.ResourceID) || operationID != outcome.Command.OperationID {
			return managedCompletion{}, false, errors.New("resource-removal marker does not match its terminal journal")
		}
		if err = settleTerminalClusterResourceMutation(s, key, operationID); err != nil {
			return managedCompletion{}, false, err
		}
		return managedCompletion{result: outcome.Result, background: true}, true, nil
	}
	return managedCompletion{}, false, nil
}

func validateLocalResourceRemovalOwner(s *Store, membership protocol.ClusterMembership, cmd protocol.Command) error {
	request := cmd.ResourceLifecycle
	if request == nil || (cmd.Kind != "network-remove" && cmd.Kind != "media-remove") || request.Action != "remove" ||
		request.ClusterID != s.State.ClusterID || request.HostID != s.State.HostID || request.ClusterID != membership.ClusterID ||
		request.HostID != membership.MasterHostID || membership.MasterHostID != s.State.HostID {
		return errors.New("resource-removal journal does not belong to this cluster master")
	}
	return nil
}

func settleTerminalClusterResourceMutation(s *Store, key, operationID string) error {
	clusterVMMu.Lock()
	clusterPeerMu.Lock()
	clusterStorageMu.Lock()
	defer clusterStorageMu.Unlock()
	defer clusterPeerMu.Unlock()
	defer clusterVMMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.Valid() != nil || peer.Membership.MasterHostID != s.State.HostID || peer.Membership.ClusterID != s.State.ClusterID || clusterAuthorityWritable(peer) != nil {
		return errors.New("cluster authority is unavailable for terminal resource-removal reconciliation")
	}
	storage, err := loadClusterStorage(s)
	if err != nil || storage.Mutations[key] != operationID {
		return errors.New("resource-removal marker changed before terminal reconciliation")
	}
	delete(storage.Mutations, key)
	if err = saveClusterStorage(s, storage); err != nil {
		return err
	}
	return nil
}

// osHostname is what this host calls itself, and what it reports as Inventory.Hostname; tests
// replace it to exercise the apply confirmation without renaming the machine.
var osHostname = os.Hostname

// ExecuteManagementNetwork performs one step of this host's staged management-network edit.
// Definite refusals carry Core's own sentence; unsettled native or storage effects
// remain needs_attention. A Controller maps a result whose error ends in
// protocol.ManagementNetworkConflict to 409 and anything else to a plain failure.
func ExecuteManagementNetwork(ctx context.Context, dir string, cmd protocol.Command) protocol.Result {
	return executeManagementNetworkWithStore(ctx, &Store{dir: dir}, cmd)
}

func executeManagementNetworkWithStore(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	dir := s.dir
	admit := func(spec protocol.ManagementNetworkSpec) ([]protocol.Bond, func(), error) {
		return admitManagementBonds(s, spec)
	}
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	v := cmd.ManagementNetwork
	if v == nil {
		result.Error = "management network command carries no request"
		return result
	}
	if v.OperationID != cmd.OperationID {
		result.Error = "management network request does not match its command"
		return result
	}
	if err := v.Valid(); err != nil {
		result.Error = err.Error()
		return result
	}
	var err error
	// Two identities, deliberately: the command's own OperationID is the managed journal's key,
	// so a redelivered command replays its recorded result instead of acting twice, while the
	// change the engine acts on is named by ChangeID. Staging creates the change, so there they
	// are the same; every later step names the change the host itself recorded and reported.
	switch v.Action {
	case "stage":
		_, err = vmhost.StageManagementNetworkAdmitted(ctx, dir, v.Spec, v.OperationID, v.ExpectedRevision, time.Duration(v.WindowSeconds)*time.Second, admit)
	case "apply":
		// The one edit that can strand a host names its target explicitly, and the host
		// itself checks the name: a Controller mirror can be stale, the hostname cannot.
		if err = confirmsThisHost(v.Confirmation); err == nil {
			status, readErr := vmhost.ReadManagementNetworkStatus(dir)
			if readErr != nil || status == nil || status.OperationID != v.ChangeID || status.Spec == nil {
				err = errors.New("management network change is unavailable")
				break
			}
			needsStorage := false
			if status.Stage == protocol.ManagementNetworkStaged {
				needsStorage, err = vmhost.ManagementBondNeedsStorage(dir, v.ChangeID)
				if err != nil {
					break
				}
			}
			if needsStorage {
				interfaces, interfaceErr := vmhost.ManagementBondStorageInterfaces(dir, v.ChangeID)
				if interfaceErr != nil {
					err = interfaceErr
					break
				}
				if err = PrepareBondStorageChange(ctx, s, v.ChangeID, interfaces); err != nil {
					break
				}
				if admit, err = PrepareManagementBondAdmission(ctx, s, *status.Spec); err != nil {
					err = errors.Join(err, RecoverBondStorageChange(ctx, s, v.ChangeID))
					break
				}
			}
			if status.Stage == protocol.ManagementNetworkApplied && status.Spec.Bond != nil {
				admit, err = PrepareManagementBondAdmission(ctx, s, *status.Spec)
				if err != nil {
					break
				}
			}
			var rec *vmhost.ManagementNetworkRecord
			if rec, err = vmhost.ApplyManagementNetworkAdmitted(ctx, dir, v.ChangeID, admit); err == nil {
				armManagementRollback(dir, rec.Deadline)
			} else if needsStorage {
				_, stage, hasScope, guardErr := vmhost.BondStorageGuardState(dir)
				if guardErr != nil {
					err = errors.Join(err, guardErr)
				} else if stage == protocol.ManagementNetworkStaged && hasScope {
					err = errors.Join(err, RecoverBondStorageChange(ctx, s, v.ChangeID))
				} else {
					err = errors.Join(err, ReconcileBondStorageChange(ctx, s))
				}
			}
		}
	case "confirm":
		_, err = vmhost.ConfirmManagementNetwork(dir, v.ChangeID)
		if err == nil {
			err = ReconcileBondStorageChange(ctx, s)
		}
	case "cancel":
		// Discards a staged change, or rolls an applied one back early at the operator's
		// request. The rollback bounces the management interface, so this result may not
		// reach the Controller until the host reports again on the previous configuration;
		// the managed journal keeps it until then.
		_, err = vmhost.CancelManagementNetwork(ctx, dir, v.ChangeID)
		if err == nil {
			err = ReconcileBondStorageChange(ctx, s)
		}
	}
	if err != nil {
		result.Error = err.Error()
		target := v.ChangeID
		if v.Action == "stage" {
			target = v.OperationID
		}
		guard, _, _, guardErr := vmhost.BondStorageGuardState(dir)
		status, statusErr := vmhost.ReadManagementNetworkStatus(dir)
		if guard == target || (guardErr != nil || statusErr != nil) && v.Action != "stage" || v.Action != "confirm" && status != nil && status.OperationID == target && status.Stage == protocol.ManagementNetworkApplied {
			result.Status = "needs_attention"
		}
		return result
	}
	result.Status = "succeeded"
	return result
}

func confirmsThisHost(confirmation string) error {
	name, err := osHostname()
	if err != nil || name == "" {
		return errors.New("this host cannot read its own name to check the confirmation")
	}
	if !strings.EqualFold(strings.TrimSpace(confirmation), name) {
		return errors.New("the confirmation does not name this host")
	}
	return nil
}

// armManagementRollback makes the deadline exact for as long as this process lives. It is an
// optimization, not the guarantee: the deadline is durable, and RecoverManagementNetwork runs
// at agent start and on every probe tick regardless. Re-arming is harmless because recovery
// takes the record lock and does nothing unless the change is still applied and out of time.
func armManagementRollback(dir string, deadline time.Time) {
	if deadline.IsZero() {
		return
	}
	time.AfterFunc(time.Until(deadline)+time.Second, func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _ = vmhost.RecoverManagementNetwork(ctx, dir)
	})
}

// BeginClusterResourceRemoval fences destructive initialization as well as Controller-issued
// cluster network or ISO removal, rename, host uplink map (clusterNetworkMapRefusal) or shared
// network host list (clusterNetworkBridgesRefusal). Core's dependency check sees only this host's
// VM definitions, so the master also reads the cluster's durable VM inventory in cluster/vms.json
// and refuses while any VM on any other host still references the resource. It fails closed
// on anything it cannot prove: no membership, no inventory, or a ready member that has not
// published at the current membership generation. Only the master accepts these commands;
// a member's own converge loop applies the master's decision through the engine directly
// and is deliberately not fenced here.
func BeginClusterResourceRemoval(ctx context.Context, s *Store, cmd protocol.Command) (func(bool, bool), error) {
	if cmd.Kind == "storage-register" && cmd.StorageInitialization != nil {
		return beginClusterStorageInitialization(ctx, s, cmd)
	}
	v := cmd.ResourceLifecycle
	if v == nil {
		return func(bool, bool) {}, nil
	}
	noun := "network"
	if v.Resource == "media" {
		noun = "ISO"
	}
	membership, err := Membership(s)
	if err != nil {
		return nil, errors.New("cluster membership is unavailable for a cluster " + noun + " change")
	}
	if membership.MasterHostID != s.State.HostID {
		return nil, errors.New("only the cluster master may remove or rename a cluster " + noun)
	}
	if v.Action == "map" {
		// The fence runs ahead of Execute's validation, so check the shape it dereferences.
		if cmd.Kind != "network-map" {
			return nil, errors.New("an uplink map must be a network-map command")
		}
		if err := protocol.ValidateResourceLifecycle(*v); err != nil {
			return nil, err
		}
		if v.PrivateBinding != nil {
			if err := preflightPrivateMap(ctx, s, membership, *v); err != nil {
				return nil, err
			}
		}
		if err := clusterNetworkMapRefusal(s, membership, *v); err != nil {
			return nil, err
		}
		if v.PrivateBinding != nil {
			clusterVMMu.Lock()
			newlyReserved, err := reserveClusterResourceMutation(s, membership, "network", v.ResourceID, cmd.OperationID)
			clusterVMMu.Unlock()
			if err != nil {
				return nil, err
			}
			if err := clusterNetworkMapRefusal(s, membership, *v); err != nil {
				if newlyReserved {
					finishClusterStorageMutation(s, clusterResourceMutationKey("network", v.ResourceID), cmd.OperationID, true)
				}
				return nil, err
			}
			finish, err := confirmClusterResourceMutation(ctx, s, membership, "network", v.ResourceID, cmd.OperationID, newlyReserved)
			if err != nil {
				return nil, err
			}
			return func(executed, definitive bool) {
				if !executed {
					finish(false, definitive)
				} else if definitive {
					_, failed, failureErr := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).PrivateNetworkMapFailure(v.ResourceID, cmd.OperationID)
					if failureErr == nil && failed {
						finish(true, true)
					}
				}
			}, nil
		}
		return func(bool, bool) {}, nil
	}
	if v.Bridges != nil {
		// From here to the end of the edit the master places no VM on the network, so none can
		// appear between this check and the change.
		release := holdSharedNetwork(s, v.ResourceID)
		if err := clusterNetworkBridgesRefusal(s, membership, *v); err != nil {
			release()
			return nil, err
		}
		return func(bool, bool) { release() }, nil
	}
	if v.Action != "remove" {
		// A rename moves a name and a generation; no VM definition references it.
		return func(bool, bool) {}, nil
	}
	if name := appsNetworkUser(membership.Apps, v.ResourceID); v.Resource == "network" && name != "" {
		return nil, errors.New("network cannot be removed while used by application " + name)
	}
	incomplete := errors.New("cluster VM inventory is incomplete; wait for every reachable member to report before removing this " + noun)
	ids := []string{v.ResourceID}
	if v.Resource == "media" {
		// An ISO imported before directory discovery has its journal ID here and its path-derived
		// ID on a host that joined later; a VM using either uses the file.
		var known bool
		if ids, known = vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).MediaAliases(v.ResourceID); !known {
			return nil, errors.New("this ISO's file may also be in another storage repository, and Nex Core has not yet scanned them; try again shortly")
		}
	}
	uses := func(vm protocol.VMCreateSpec) bool {
		return slices.ContainsFunc(ids, func(id string) bool { return clusterVMUsesResource(vm, v.Resource, id) })
	}
	clusterVMMu.Lock()
	if v.Resource == "network" {
		restores, err := restoringHosts(s, membership, v.ResourceID)
		if err != nil {
			clusterVMMu.Unlock()
			return nil, err
		}
		if len(restores) != 0 {
			clusterVMMu.Unlock()
			return nil, errors.New("network cannot be removed while used by a restore")
		}
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		clusterVMMu.Unlock()
		return nil, incomplete
	}
	for _, vm := range state.VMs {
		if validateClusterVMSnapshotCatalog(vm) != nil {
			clusterVMMu.Unlock()
			return nil, errors.New("cluster VM snapshot catalog is invalid")
		}
		if slices.ContainsFunc(ids, func(id string) bool { return clusterVMSnapshotUsesResource(vm, v.Resource, id) }) {
			clusterVMMu.Unlock()
			return nil, errors.New("resource is required by a retained VM snapshot")
		}
		if uses(vm.Spec) || (vm.PendingUpdate != nil && uses(vm.PendingUpdate.Next)) || (vm.PendingMigration != nil && uses(vm.PendingMigration.Next)) {
			clusterVMMu.Unlock()
			return nil, errors.New("resource is still referenced by a cluster VM definition")
		}
		if v.Resource == "media" {
			for _, id := range ids {
				if err := clusterVMSnapshotMediaArtifactRefusal(s, vm, id); err != nil {
					clusterVMMu.Unlock()
					return nil, err
				}
			}
		}
	}
	for _, member := range membership.Members {
		if member.HostID == s.State.HostID {
			continue
		}
		if member.Status == "ejected" {
			continue
		}
		// A member recorded behind is held to the VMs it last reported.
		inventory, reported := state.Inventory[member.HostID]
		if !reported || inventory.HostID != member.HostID || (clusterMemberAcknowledges(member) && inventory.Generation != membership.Generation) {
			clusterVMMu.Unlock()
			return nil, incomplete
		}
		if v.Resource == "network" && slices.Contains(inventory.CloneNetworks, v.ResourceID) {
			clusterVMMu.Unlock()
			return nil, errors.New("network cannot be removed while used by a clone")
		}
		for _, vm := range inventory.VMs {
			if uses(vm) {
				clusterVMMu.Unlock()
				if noun == "network" {
					return nil, errors.New("network cannot be removed while used by VM " + vm.ID + " on host " + member.HostID)
				}
				return nil, errors.New("ISO cannot be removed while attached to VM " + vm.ID + " on host " + member.HostID)
			}
		}
	}

	newlyReserved, err := reserveClusterResourceMutation(s, membership, v.Resource, v.ResourceID, cmd.OperationID)
	clusterVMMu.Unlock()
	if err != nil {
		return nil, err
	}
	return confirmClusterResourceMutation(ctx, s, membership, v.Resource, v.ResourceID, cmd.OperationID, newlyReserved)
}

func beginClusterStorageInitialization(ctx context.Context, s *Store, cmd protocol.Command) (func(bool, bool), error) {
	if cmd.Storage == nil || cmd.Storage.ClusterID != s.State.ClusterID || cmd.Storage.HostID != s.State.HostID {
		return nil, errors.New("storage initialization does not address this cluster master")
	}
	if err := cmd.StorageInitialization.Valid(*cmd.Storage); err != nil {
		return nil, err
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID || membership.ClusterID != s.State.ClusterID {
		return nil, errors.New("storage initialization requires the cluster master")
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if previous, ok := engine.JournaledCommand(cmd.OperationID); ok && reflect.DeepEqual(previous, cmd) {
		if _, settled, err := engine.SettledStorageInitialization(cmd.OperationID, s.State.ClusterID, s.State.HostID); err != nil {
			return nil, err
		} else if settled {
			// Execute returns this exact terminal result without native effects.
			return func(bool, bool) {}, nil
		}
	}
	clusterVMMu.Lock()
	newlyReserved, err := reserveClusterResourceMutation(s, membership, protocol.ClusterResourceStorageInitialization, cmd.OperationID, cmd.OperationID)
	clusterVMMu.Unlock()
	if err != nil {
		return nil, err
	}
	finish, err := confirmClusterResourceMutation(ctx, s, membership, protocol.ClusterResourceStorageInitialization, cmd.OperationID, cmd.OperationID, newlyReserved)
	if err != nil {
		return nil, err
	}
	return func(executed, definitive bool) {
		if !executed {
			finish(false, definitive)
		}
		// Executed operations retire only when a storage authority snapshot
		// contains their terminal repository or original-Core failure proof.
	}, nil
}

// The caller holds clusterVMMu. Reservation and freeze share VM → peer → storage
// lock order, so an already queued command cannot enter native work after freeze.
func reserveClusterResourceMutation(s *Store, membership protocol.ClusterMembership, resource, id, operation string) (bool, error) {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.Valid() != nil || peer.Membership.MasterHostID != s.State.HostID || peer.Membership.Generation != membership.Generation {
		return false, errors.New("cluster authority changed before the resource mutation could be reserved")
	}
	if err := clusterAuthorityWritable(peer); err != nil {
		return false, err
	}
	if resource == "network" && bondJoinFrozen(s, peer) {
		return false, errors.New("network mutations are frozen for retained bond join adoption")
	}
	clusterStorageMu.Lock()
	defer clusterStorageMu.Unlock()
	storage, err := loadClusterStorage(s)
	if err != nil {
		return false, err
	}
	key := clusterResourceMutationKey(resource, id)
	if storage.Mutations[key] != "" {
		if storage.Mutations[key] != operation {
			return false, errors.New("another resource removal is pending")
		}
		return false, nil
	}
	storage.Mutations[key] = operation
	if _, err := clusterResourceMutationsFromStorage(storage); err != nil {
		return false, err
	}
	return true, saveClusterStorage(s, storage)
}

func confirmClusterResourceMutation(ctx context.Context, s *Store, membership protocol.ClusterMembership, resource, id, operation string, newlyReserved bool) (func(bool, bool), error) {
	key := clusterResourceMutationKey(resource, id)
	if err := confirmClusterResourceMutationReplica(ctx, s, membership, resource, id, operation); err != nil {
		// No native work has started on a newly reserved invocation. An
		// earlier ambiguous invocation retains its marker after a failed retry.
		if newlyReserved {
			finishClusterStorageMutation(s, key, operation, true)
		}
		return nil, err
	}
	return func(executed, definitive bool) {
		finishClusterStorageMutation(s, key, operation, definitive && (executed || newlyReserved))
	}, nil
}

// confirmClusterResourceMutationReplica proves every member not recorded behind has stored the exact
// marker before the caller can begin native removal. Push is single-flight and may return
// early, so only a matching post-ACK is evidence. Locks are released during peer I/O, then
// the marker, authority and membership are rechecked before returning.
func confirmClusterResourceMutationReplica(ctx context.Context, s *Store, membership protocol.ClusterMembership, resource, id, operation string) error {
	pushErr := pushReplicasWaitingForBusy(ctx, s)
	replica, digest, err := buildClusterAuthorityReplica(s)
	if err != nil {
		return errors.Join(pushErr, errors.New("cluster resource mutation authority replica is unavailable"))
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || peer.Membership.Valid() != nil || peer.Membership.MasterHostID != s.State.HostID ||
		peer.Membership.Generation != membership.Generation || peer.AuthorityGeneration == 0 || peer.AuthorityDigest != digest {
		return errors.Join(pushErr, errors.New("cluster resource mutation authority changed before members acknowledged it"))
	}
	replica.Generation = peer.AuthorityGeneration
	for _, member := range peer.Membership.Members {
		if member.HostID == s.State.HostID || !clusterMemberAcknowledges(member) {
			continue
		}
		if member.PeerOrigin == "" || !clusterReplicaPostAckMatches(s, member.HostID, replica.Generation, digest) {
			return errors.Join(pushErr, errors.New("every reachable cluster member must acknowledge the resource mutation marker before native work"))
		}
	}

	clusterVMMu.Lock()
	clusterPeerMu.Lock()
	clusterStorageMu.Lock()
	currentPeer, peerErr := loadClusterPeer(s)
	owners, ownerErr := loadClusterVMs(s)
	storage, storageErr := loadClusterStorage(s)
	currentMutations, mutationErr := clusterResourceMutationsFromStorage(storage)
	key := clusterResourceMutationKey(resource, id)
	vmMatches := false
	if ownerErr == nil {
		vmBytes, marshalErr := json.Marshal(owners.VMs)
		vmMatches = marshalErr == nil && string(vmBytes) == string(replica.VMs)
	}
	valid := peerErr == nil && ownerErr == nil && storageErr == nil && mutationErr == nil && vmMatches &&
		currentPeer.Membership.Valid() == nil && currentPeer.Membership.MasterHostID == s.State.HostID &&
		currentPeer.Membership.Generation == membership.Generation && currentPeer.AuthorityGeneration == replica.Generation &&
		currentPeer.AuthorityDigest == digest && clusterAuthorityWritable(currentPeer) == nil &&
		storage.Mutations[key] == operation && reflect.DeepEqual(currentMutations, replica.ResourceMutations)
	clusterStorageMu.Unlock()
	clusterPeerMu.Unlock()
	clusterVMMu.Unlock()
	if !valid {
		return errors.Join(pushErr, errors.New("cluster resource mutation authority changed after member acknowledgement"))
	}
	return nil
}

func clusterVMUsesResource(vm protocol.VMCreateSpec, resource, id string) bool {
	if resource == "media" {
		return vm.MediaID == id || vm.DriversMediaID == id
	}
	for _, nic := range vm.NICs {
		if nic.NetworkID == id {
			return true
		}
	}
	return false
}

// reconcileRemoteVMCreateStopped is intentionally a Core worker path, not a Controller
// retry. A remote-backed create that died while defining has already reserved a master-owned
// VM identity; only a current owner and storage validation may let its stopped definition be
// observed and settled. The vmhost method has no create/start/delete path.
func reconcileRemoteVMCreateStopped(ctx context.Context, s *Store, engine *vmhost.ManagedEngine) error {
	work, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return engine.ReconcileRemoteVMCreateStopped(work, func(ctx context.Context, v protocol.VMCreateSpec) error {
		if v.ID == "" || v.ClusterID != s.State.ClusterID || v.HostID != s.State.HostID || protocol.ValidateVMSpec(v) != nil {
			return errors.New("remote VM definition no longer matches this Core identity")
		}
		observed, shared, err := clusterSharedVM(ctx, s, protocol.Command{Kind: "vm-create", VM: &v})
		if err != nil {
			return err
		}
		if !shared || observed.ID != v.ID || observed.Revision != v.Revision || len(observed.Disks) != len(v.Disks) {
			return errors.New("Core cannot confirm this creation: its storage is not shared by the cluster. Check the VM on its host")
		}
		// define with create=false is the established idempotent owner check. It refuses
		// an absent or foreign master record and does not issue a permit or native action.
		if err = clusterVMRequestPeer(ctx, s, v.ID, "define", nil, false, &v, nil); err != nil {
			return errors.New("The cluster master does not confirm that this host owns the VM. Core will check again")
		}
		_, err = clusterVMExecutionContext(ctx, s, v)
		return err
	}, func(v protocol.VMCreateSpec) error {
		if !v.Autostart {
			return nil
		}
		// Suppress a later periodic autostart in this boot before exposing a recovered
		// stopped VM to Applied. A prior claim is already the desired suppression.
		_, err := ClaimClusterVMAutostartAttempt(s.dir, v.ID)
		return err
	})
}

// reconcileRemoteVMUpdate revalidates this Core's identity and cluster execution context for
// the update's VM before any observation. It deliberately does not use the define owner
// check: the master refuses it while the update it would settle is still pending.
func reconcileRemoteVMUpdate(ctx context.Context, s *Store, engine *vmhost.ManagedEngine) error {
	work, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return engine.ReconcileRemoteVMUpdate(work, func(ctx context.Context, v protocol.VMCreateSpec) error {
		if v.ID == "" || v.ClusterID != s.State.ClusterID || v.HostID != s.State.HostID || protocol.ValidateVMSpec(v) != nil {
			return errors.New("remote VM definition no longer matches this Core identity")
		}
		_, err := clusterVMExecutionContext(ctx, s, v)
		return err
	})
}

// growthRetry is when an interrupted edit that could not be finished is tried again, and why the
// last try did not.
type growthRetry struct {
	next   time.Time
	delay  time.Duration
	reason string
}

// finishInterruptedGrowths finishes edits that were interrupted after a disk grew, for VMs that are
// off (growthProven). Each runs through the admissions of its own request again, so the master
// first confirms that this host still owns the VM and that the edit is the one it waits for. One
// that is not finished is tried again ever more rarely, at least once an hour.
func finishInterruptedGrowths(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, retries map[string]growthRetry) {
	requests, err := engine.InterruptedGrowths(ctx)
	if err != nil || len(requests) == 0 {
		return
	}
	journal, err := savedJournal(s)
	if err != nil {
		return
	}
	for _, request := range requests {
		retry := retries[request.OperationID]
		if time.Now().Before(retry.next) || hasUnsettledBackup(journal, request.VM.ID) || hasUnsettledSnapshot(journal, request.VM.ID) {
			continue
		}
		result, err := runManagedCommand(vmhost.WithFinishUpdate(ctx, false), engine, s, request)
		if err == nil && result.Status == "succeeded" {
			delete(retries, request.OperationID)
			continue
		}
		reason := cmp.Or(result.Error, fmt.Sprint(err))
		if reason != retry.reason {
			log.Printf("the interrupted change of VM %s is not finished yet: %s", request.VM.ID, reason)
		}
		delay := min(max(2*retry.delay, 2*time.Minute), time.Hour)
		retries[request.OperationID] = growthRetry{time.Now().Add(delay), delay, reason}
	}
}

func clusterMemberStorageRegistrationDenied(membership protocol.ClusterMembership, hostID string, storage *protocol.StorageRegistration) bool {
	return membership.MasterHostID != hostID && storage != nil && protocol.IsClusterSharedStorage(*storage)
}

func commandReferencesRemoteStorage(ctx context.Context, s *Store, cmd protocol.Command) bool {
	if cmd.Storage != nil && protocol.IsClusterSharedStorage(*cmd.Storage) {
		return true
	}
	ids := clusterStorageCommandIDs(ctx, s, cmd, true)
	if len(ids) == 0 {
		return false
	}
	managed, _ := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(ctx)
	for _, storage := range managed.Storage {
		for _, id := range ids {
			if storage.ID == id && protocol.IsClusterSharedStorage(storage) {
				return true
			}
		}
	}
	return false
}

// clusterAddressedCommand names the commands the Controller sends to the cluster master about
// the cluster's repositories: the master names the host inside the request and reaches it
// itself. Every other managed command is addressed to the host that carries it out.
func clusterAddressedCommand(kind string) bool {
	return kind == "bond-network-create" || kind == "bond-network-resume" || kind == "bond-network-cancel" || kind == "cluster-rename" || kind == "cluster-ha" || kind == "cluster-ha-approval" || kind == "cluster-tag-colour" || slices.Contains(protocol.AppsCommandKinds, kind) || kind == "storage-zfs-provision" || kind == "storage-zfs-replace" || kind == "storage-import-vms"
}

func commandHost(cmd protocol.Command) string {
	if cmd.Bond != nil {
		return cmd.Bond.HostID
	}
	switch cmd.Kind {
	case "storage-register":
		if cmd.Storage != nil {
			return cmd.Storage.HostID
		}
	case "storage-update", "storage-recheck", "storage-detach":
		if cmd.StorageLifecycle != nil {
			return cmd.StorageLifecycle.HostID
		}
	case "storage-credential-retire":
		if cmd.CredentialRetire != nil {
			return cmd.CredentialRetire.HostID
		}
	case "cluster-member-join", "cluster-storage-reconcile", "cluster-maintenance", "cluster-transfer", "cluster-update", "cluster-migrate", "cluster-snapshot-settle":
		// Maintenance, a master change, an eject and a restart confirmation are performed
		// by the master, so the command's target is the master, not the subject host.
		if cmd.Cluster != nil {
			return cmd.Cluster.Membership.MasterHostID
		}
	case protocol.CrossSiteKindMigrate, protocol.CrossSiteKindCancel, protocol.CrossSiteKindCleanup:
		// A cross-site move is the source master's own durable job, so the command's target is the master.
		if cmd.Cluster != nil {
			return cmd.Cluster.Membership.MasterHostID
		}
	case protocol.ControllerHandoverCommandKind:
		if cmd.ControllerHandover != nil {
			return cmd.ControllerHandover.MasterHostID
		}
	case "cluster-recover":
		// The guided recovery is the master's own job, so the command's target is the master.
		if cmd.Cluster != nil {
			return cmd.Cluster.Membership.MasterHostID
		}
	case "cluster-evacuate", "cluster-host-power":
		// A host evacuation is the master's own durable job, so the command's target is the master.
		if cmd.Cluster != nil {
			return cmd.Cluster.Membership.MasterHostID
		}
	case "cluster-promote":
		// A promotion is the one transfer the master cannot perform: it is gone. The
		// command goes to the surviving member the operator selected.
		if cmd.Cluster != nil {
			return cmd.Cluster.MemberHostID
		}
	case "cluster-join":
		// The only cluster command addressed to a host that is not the master: the joining
		// host performs the whole exchange itself. Run executes it, not the worker,
		// because completing it rewrites the cluster identity the worker snapshotted.
		if cmd.Cluster != nil {
			return cmd.Cluster.MemberHostID
		}
	case "management-network":
		if cmd.ManagementNetwork != nil {
			return cmd.ManagementNetwork.HostID
		}
	case protocol.ImageUpdateCommandKind:
		if cmd.ImageUpdate != nil {
			return cmd.ImageUpdate.HostID
		}
	case protocol.SystemDiskReplaceCommandKind:
		if cmd.SystemDiskReplace != nil {
			return cmd.SystemDiskReplace.HostID
		}
	case "network-register":
		if cmd.Network != nil {
			return cmd.Network.HostID
		}
	case "network-remove", "network-update", "network-map", "media-remove":
		if cmd.ResourceLifecycle != nil {
			return cmd.ResourceLifecycle.HostID
		}
	case "iso-import":
		if cmd.Media != nil {
			return cmd.Media.HostID
		}
	case "vm-create", "vm-update", "snapshot-create", "snapshot-revert", "snapshot-delete", "snapshot-metadata", "snapshot-clone", "backup-now":
		if cmd.VM != nil {
			return cmd.VM.HostID
		}
	case "backup-restore-as-new":
		if cmd.Restore != nil {
			return "" // restore-as-new targets local host placement chosen later
		}
	case "backup-restore-replace":
		return ""
	case "vm-power":
		if cmd.Power != nil {
			return cmd.Power.HostID
		}
	case "vm-delete":
		if cmd.Delete != nil {
			return cmd.Delete.HostID
		}
	case "vm-media":
		if cmd.VMMedia != nil {
			return cmd.VMMedia.HostID
		}
	case "vm-disk-detach", "vm-disk-migrate":
		if cmd.DiskDetach != nil {
			return cmd.DiskDetach.HostID
		}
	case "vm-disk-attach":
		if cmd.DiskAttach != nil {
			return cmd.DiskAttach.HostID
		}
	case "vm-release-retained":
		if cmd.ReleaseRetained != nil {
			return cmd.ReleaseRetained.HostID
		}
	}
	return ""
}

func bondStorageConsumerCommand(cmd protocol.Command) bool {
	if isClusterVMStopOnly(cmd) {
		return false
	}
	return strings.HasPrefix(cmd.Kind, "vm-") || strings.HasPrefix(cmd.Kind, "storage-") || strings.HasPrefix(cmd.Kind, "snapshot-") || strings.HasPrefix(cmd.Kind, "backup-") || cmd.Kind == "media-remove" || cmd.Kind == "iso-import" || cmd.Kind == "cluster-migrate" || cmd.Kind == "cluster-snapshot-settle" || cmd.Kind == "cluster-storage-reconcile"
}
