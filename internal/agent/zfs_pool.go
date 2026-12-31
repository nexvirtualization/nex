// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Cluster-wide ZFS provisioning has one durable master receipt and one local receipt
// per host.  The master never guesses a member's devices or retries a destructive
// action after an ambiguous member result.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	clusterZFSPath  = "/api/v1/cluster/zfs-provision"
	clusterZFSLimit = 128 << 10
)

type zfsPoolOperation struct {
	Request      protocol.ZFSProvisionRequest               `json:"request"`
	RepositoryID string                                     `json:"repository_id"`
	Outcomes     map[string]protocol.ZFSProvisionHostResult `json:"outcomes"`
}
type zfsPoolState struct {
	Operations map[string]zfsPoolOperation `json:"operations"`
}

func sameZFSProvisionReplay(operationID string, saved zfsPoolOperation, incoming protocol.ZFSProvisionRequest) bool {
	if incoming.RepositoryID == "" && saved.RepositoryID == zfsRepositoryID(operationID) {
		incoming.RepositoryID = saved.RepositoryID
	}
	return reflect.DeepEqual(saved.Request, incoming)
}

type zfsPoolPeerRequest struct {
	OperationID  string                       `json:"operation_id"`
	RepositoryID string                       `json:"repository_id"`
	Request      protocol.ZFSProvisionRequest `json:"request"`
	Host         protocol.ZFSProvisionHost    `json:"host"`
}

var clusterZFSMu sync.Mutex

// Serializes pool provisioning in one Core process; use per-operation
// locks only if independently selected disks need concurrent provisioning.
var clusterZFSRunMu sync.Mutex

// clusterZFSExecuteLocal is a seam for the peer and aggregate checks. The real
// worker remains the only code that touches disks.
var clusterZFSExecuteLocal = executeClusterZFSLocal
var clusterZFSSucceededReceipt = func(ctx context.Context, s *Store, operationID, repositoryID string, request protocol.ZFSProvisionRequest, host protocol.ZFSProvisionHost) bool {
	return vmhost.NewZFSProvisioner(filepath.Join(s.dir, "zfs/provision")).CanResumeZFSProvision(ctx, operationID, repositoryID, request, host)
}

func clusterZFSFile(s *Store) string { return filepath.Join(s.dir, "zfs/pool.json") }
func loadClusterZFS(s *Store) (zfsPoolState, error) {
	state := zfsPoolState{Operations: map[string]zfsPoolOperation{}}
	b, err := os.ReadFile(clusterZFSFile(s))
	if os.IsNotExist(err) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if json.Unmarshal(b, &state) != nil || state.Operations == nil {
		return state, errors.New("invalid ZFS pool journal")
	}
	return state, nil
}
func saveClusterZFS(s *Store, state zfsPoolState) error {
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(clusterZFSFile(s), b, 0600)
}

// ClusterZFSInventory is the master-owned adoption projection. A member reports
// its normal local storage registration, never a competing aggregate record.
func ClusterZFSInventory(s *Store) []protocol.ZFSProvisionHostResult {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return nil
	}
	clusterZFSMu.Lock()
	defer clusterZFSMu.Unlock()
	state, err := loadClusterZFS(s)
	if err != nil {
		return nil
	}
	// Project one latest durable outcome per repository/host so a fresh
	// Controller never sees duplicate or map-order-dependent rows.
	aggregates := foldClusterZFSOperations(state)
	repositories := make([]string, 0, len(aggregates))
	for repositoryID := range aggregates {
		repositories = append(repositories, repositoryID)
	}
	slices.Sort(repositories)
	var out []protocol.ZFSProvisionHostResult
	for _, repositoryID := range repositories {
		outcomes := aggregates[repositoryID].Outcomes
		hosts := make([]string, 0, len(outcomes))
		for host := range outcomes {
			hosts = append(hosts, host)
		}
		slices.Sort(hosts)
		for _, host := range hosts {
			out = append(out, outcomes[host])
		}
	}
	return out
}

// foldClusterZFSOperations merges every durable operation for a repository in
// deterministic operation order. A configure-host call appends another intent
// for the same canonical repository, and a later one must never hide an earlier
// successful host from a fresh Controller.
func foldClusterZFSOperations(state zfsPoolState) map[string]zfsPoolOperation {
	ids := make([]string, 0, len(state.Operations))
	for id := range state.Operations {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	aggregates := map[string]zfsPoolOperation{}
	for _, id := range ids {
		op := state.Operations[id]
		merged, found := aggregates[op.RepositoryID]
		if !found {
			merged = zfsPoolOperation{Request: op.Request, RepositoryID: op.RepositoryID, Outcomes: map[string]protocol.ZFSProvisionHostResult{}}
		}
		if op.Request.Name != "" {
			merged.Request.Name, merged.Request.Scope = op.Request.Name, op.Request.Scope
		}
		for host, outcome := range op.Outcomes {
			merged.Outcomes[host] = outcome
		}
		aggregates[op.RepositoryID] = merged
	}
	return aggregates
}

// ClusterZFSStorageProjection publishes one master-owned logical registration per
// repository with explicit local-host observations. It does not make the
// repository shared or copy a member identity onto the master.
func ClusterZFSStorageProjection(ctx context.Context, s *Store, storage []protocol.StorageRegistration) []protocol.StorageRegistration {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return storage
	}
	clusterZFSMu.Lock()
	state, err := loadClusterZFS(s)
	clusterZFSMu.Unlock()
	if err != nil {
		return storage
	}
	out := append([]protocol.StorageRegistration(nil), storage...)
	aggregates := foldClusterZFSOperations(state)
	repositories := make([]string, 0, len(aggregates))
	for id := range aggregates {
		repositories = append(repositories, id)
	}
	slices.Sort(repositories)
	for _, repositoryID := range repositories {
		op := aggregates[repositoryID]
		// Each configured host is probed over the peer API at most once per
		// repository per projection pass.
		probed := map[string]protocol.ZFSHostAccess{}
		observe := func(hostID string) protocol.ZFSHostAccess {
			access, seen := probed[hostID]
			if !seen {
				access = observeClusterZFSAccess(ctx, s, hostID, op.RepositoryID, storage)
				probed[hostID] = access
			}
			return access
		}
		generation := zfsLifecycleGeneration(s, repositoryID)
		hasSucceededHost := false
		for _, outcome := range op.Outcomes {
			if outcome.Status == "succeeded" {
				hasSucceededHost = true
				break
			}
		}
		index := -1
		for i := range out {
			if out[i].ID == op.RepositoryID {
				index = i
				break
			}
		}
		// A durable intent alone is not a repository.  Older builds mistakenly
		// overwrote a successful provision outcome with a later lifecycle error.
		// Repair only that historical journal shape when a configured host still
		// reports the Core-provisioned registration with both native GUIDs and a
		// path.  This is an authenticated current native observation, never an
		// inferred success from a failed lifecycle operation.
		if index < 0 && !hasSucceededHost && !zfsPoolHasObservedRegistration(op, observe) {
			continue
		}
		synthetic := index < 0
		if index < 0 {
			out = append(out, vmhost.ZFSProvisionStorage(op.RepositoryID, op.Request.ClusterID, s.State.HostID, op.Request.Name))
			index = len(out) - 1
			out[index].ZFSScope = op.Request.Scope
			out[index].Generation = generation
			out[index].Capabilities = protocol.StorageCapabilities{VMDisk: true, Thin: true}
			out[index].Status = "succeeded"
			out[index].Error = ""
		}
		out[index].Generation = generation
		access := make([]protocol.ZFSHostAccess, 0, len(op.Outcomes))
		liveHost := false
		hosts := make([]string, 0, len(op.Outcomes))
		for host := range op.Outcomes {
			hosts = append(hosts, host)
		}
		slices.Sort(hosts)
		for _, host := range hosts {
			v := op.Outcomes[host]
			observed := observe(host)
			if observed.PoolGUID == "" {
				observed.PoolGUID = v.PoolGUID
			}
			if observed.DatasetGUID == "" {
				observed.DatasetGUID = v.DatasetGUID
			}
			// An unobservable host has no path: back-filling the repository mount
			// path there would claim access this host is not reporting.
			if observed.Path == "" && observed.Error == "" && out[index].Source.ZFS != nil {
				observed.Path = out[index].Source.ZFS.MountPath
			}
			liveHost = liveHost || (observed.Readable && observed.Writable && observed.Path != "" && observed.Error == "")
			access = append(access, observed)
		}
		if synthetic && !liveHost {
			// A stale aggregate outcome cannot resurrect a repository after its
			// native receipt disappeared. Keep the host-owned intent visible, but
			// make it ineligible until an authenticated current host observation.
			out[index].Status = "unknown"
			out[index].Error = "No recent report from this repository's host."
		}
		out[index].ZFSProvisioned, out[index].ZFSScope, out[index].ZFSHostAccess = true, op.Request.Scope, access
	}
	// Cluster detach removes the master aggregate record only after every member
	// has durably unregistered its local alias.  The master may have no local
	// dataset of its own, so retain its completed lifecycle receipt as the
	// canonical tombstone a replacement Controller needs to remove the mirror.
	for _, tombstone := range clusterZFSDetachTombstones(s) {
		newerRegistration := false
		for _, entry := range out {
			if entry.ID == tombstone.ID && !entry.Tombstone && entry.Generation > tombstone.Generation {
				newerRegistration = true
				break
			}
		}
		if newerRegistration {
			continue
		}
		filtered := out[:0]
		for _, entry := range out {
			if entry.ID != tombstone.ID {
				filtered = append(filtered, entry)
			}
		}
		out = append(filtered, tombstone)
	}
	return out
}

func clusterZFSDetachTombstones(s *Store) []protocol.StorageRegistration {
	clusterZFSMu.Lock()
	defer clusterZFSMu.Unlock()
	lifecycle, err := loadZFSLifecycleState(s)
	if err != nil {
		return nil
	}
	var out []protocol.StorageRegistration
	for _, completion := range lifecycle.Operations {
		if !completion.DetachReady || (!completion.Completed && zfsPoolRepositoryExists(s, completion.RepositoryID)) || completion.RepositoryID == "" || completion.ClusterID == "" || completion.HostID == "" || completion.Generation == 0 {
			continue
		}
		out = append(out, protocol.StorageRegistration{ID: completion.RepositoryID, ClusterID: completion.ClusterID, HostID: completion.HostID, Generation: completion.Generation, Tombstone: true, Kind: protocol.StorageKindZFS, ZFSProvisioned: true, ZFSScope: "cluster"})
	}
	slices.SortFunc(out, func(a, b protocol.StorageRegistration) int { return strings.Compare(a.ID, b.ID) })
	return out
}

func zfsPoolRepositoryExists(s *Store, repositoryID string) bool {
	state, err := loadClusterZFS(s)
	if err != nil {
		return true // unreadable state must never manufacture a deletion.
	}
	for _, operation := range state.Operations {
		if operation.RepositoryID == repositoryID {
			return true
		}
	}
	return false
}

func zfsPoolHasObservedRegistration(op zfsPoolOperation, observe func(string) protocol.ZFSHostAccess) bool {
	for hostID := range op.Outcomes {
		access := observe(hostID)
		if access.PoolGUID != "" && access.DatasetGUID != "" && access.Path != "" && access.Error == "" {
			return true
		}
	}
	return false
}

// zfsHostAccess is the one shape a host's ZFS repository observation takes, whether this
// host reports its own or answers the master's peer probe.
func zfsHostAccess(hostID string, entry protocol.StorageRegistration) protocol.ZFSHostAccess {
	return protocol.ZFSHostAccess{HostID: hostID, PoolGUID: entry.Identity.ZFS.PoolGUID, DatasetGUID: entry.Identity.ZFS.DatasetGUID, Path: entry.Path, Readable: entry.Access.Readable, Writable: entry.Access.Writable, TotalBytes: entry.Access.TotalBytes, AvailableBytes: entry.Access.AvailableBytes, ObservedAt: entry.Access.ObservedAt, Error: entry.Access.Error, Pool: entry.Access.ZFSPool}
}

func observeClusterZFSAccess(ctx context.Context, s *Store, hostID, repositoryID string, storage []protocol.StorageRegistration) protocol.ZFSHostAccess {
	if hostID == s.State.HostID {
		for _, entry := range storage {
			if entry.ID == repositoryID && entry.ZFSProvisioned && entry.Identity.ZFS != nil {
				return zfsHostAccess(hostID, entry)
			}
		}
		return protocol.ZFSHostAccess{HostID: hostID, Error: "This host has not reported the ZFS repository yet."}
	}
	membership, err := Membership(s)
	if err != nil {
		return protocol.ZFSHostAccess{HostID: hostID, Error: "Could not read the cluster's host list."}
	}
	for _, member := range membership.Members {
		// The same fence the lifecycle dispatcher applies: a member that is not
		// a ready current member is not an authority on this repository.
		if member.HostID != hostID || member.PeerOrigin == "" || member.Status != "ready" || member.Generation != membership.Generation {
			continue
		}
		probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		client, err := ClusterMemberPeerClient(s, member.PeerOrigin, hostID)
		if err != nil {
			cancel()
			return protocol.ZFSHostAccess{HostID: hostID, Error: "Could not reach this host to check the repository."}
		}
		defer client.CloseIdleConnections()
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, strings.TrimRight(member.PeerOrigin, "/")+clusterZFSPath+"/"+repositoryID+"/access", nil)
		if err != nil {
			cancel()
			return protocol.ZFSHostAccess{HostID: hostID, Error: "Could not reach this host to check the repository."}
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			return protocol.ZFSHostAccess{HostID: hostID, Error: "Could not reach this host to check the repository."}
		}
		defer func() { resp.Body.Close(); cancel() }()
		var access protocol.ZFSHostAccess
		if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, clusterZFSLimit)).Decode(&access) != nil || access.HostID != hostID {
			return protocol.ZFSHostAccess{HostID: hostID, Error: "Could not reach this host to check the repository."}
		}
		return access
	}
	return protocol.ZFSHostAccess{HostID: hostID, Error: "This host is not ready in the cluster, so its access is unknown."}
}

func zfsPoolRequest(cmd protocol.Command, identity State) (protocol.ZFSProvisionRequest, error) {
	if cmd.OperationID == "" || cmd.ZFSProvision == nil || protocol.ValidateZFSProvision(*cmd.ZFSProvision) != nil {
		return protocol.ZFSProvisionRequest{}, errors.New("invalid ZFS provision command")
	}
	r := *cmd.ZFSProvision
	if r.ClusterID != identity.ClusterID {
		return r, errors.New("ZFS provision targets another cluster")
	}
	return r, nil
}

// validateClusterZFSNewOp checks a configure-host request against the repository's durable
// operations; a create request (no repository ID) has nothing to check.
func validateClusterZFSNewOp(state zfsPoolState, request protocol.ZFSProvisionRequest) error {
	if request.RepositoryID == "" {
		return nil
	}
	exists := false
	var canonical protocol.ZFSProvisionRequest
	configuredHosts := map[string]bool{}
	for _, prior := range state.Operations {
		if prior.RepositoryID != request.RepositoryID {
			continue
		}
		if !exists {
			canonical = prior.Request
		}
		exists = true
		for _, host := range prior.Request.Hosts {
			configuredHosts[host.HostID] = true
		}
	}
	if !exists {
		return errors.New("ZFS repository ID is not a Core-owned repository")
	}
	if canonical.Scope != "cluster" || request.Scope != "cluster" || request.Name != canonical.Name {
		return errors.New("existing ZFS repository may only configure additional hosts with its durable cluster scope and name")
	}
	for _, host := range request.Hosts {
		if configuredHosts[host.HostID] {
			return errors.New("existing ZFS host configuration must be replayed exactly, not replaced")
		}
	}
	return nil
}

// zfsNamedHost prefixes msg with the host unless msg already names it.
func zfsNamedHost(prefix, hostID, msg string) string {
	if strings.Contains(msg, hostID) {
		return msg
	}
	return prefix + hostID + ": " + msg
}

// clusterZFSCheckHostBuiltIn requires a host to report built-in OpenZFS ready before any
// host's disks are journaled or touched.
func clusterZFSCheckHostBuiltIn(ctx context.Context, s *Store, membership protocol.ClusterMembership, hostID string) error {
	if hostID == s.State.HostID {
		if err := checkLocalBuiltInZFS(ctx); err != nil {
			return errors.New(zfsNamedHost("selected ZFS host ", hostID, err.Error()))
		}
		return nil
	}
	unreachable := fmt.Errorf("selected ZFS host %s is unreachable; reconnect it before provisioning ZFS storage", hostID)
	member, ok := clusterMemberByID(membership, hostID)
	if !ok || member.PeerOrigin == "" {
		return unreachable
	}
	client, err := ClusterMemberPeerClient(s, member.PeerOrigin, hostID)
	if err != nil {
		return unreachable
	}
	defer client.CloseIdleConnections()
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, strings.TrimRight(member.PeerOrigin, "/")+clusterZFSPath+"/check", nil)
	if err != nil {
		return unreachable
	}
	resp, err := client.Do(req)
	if err != nil {
		return unreachable
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	detail := strings.TrimSpace(string(body))
	if detail == "" {
		detail = fmt.Sprintf("built-in OpenZFS readiness check failed (HTTP %d)", resp.StatusCode)
	}
	return errors.New(zfsNamedHost("selected ZFS host ", hostID, detail))
}

func persistZFSOutcome(s *Store, operationID, hostID string, outcome protocol.ZFSProvisionHostResult) (zfsPoolOperation, error) {
	clusterZFSMu.Lock()
	defer clusterZFSMu.Unlock()
	state, err := loadClusterZFS(s)
	if err != nil {
		return zfsPoolOperation{}, err
	}
	op := state.Operations[operationID]
	if op.Outcomes == nil {
		op.Outcomes = map[string]protocol.ZFSProvisionHostResult{}
	}
	op.Outcomes[hostID] = outcome
	state.Operations[operationID] = op
	return op, saveClusterZFS(s, state)
}

// ExecuteClusterZFSProvision is the master-side aggregate. It persists exact device
// selections before contacting any member, so a retry can only replay them.
func ExecuteClusterZFSProvision(ctx context.Context, s *Store, cmd protocol.Command) (protocol.Result, error) {
	return executeClusterZFSProvision(ctx, s, cmd, false)
}

// executeClusterZFSProvision returns a background resume's marker error so its worker
// retries; a foreground request reports it in the result.
func executeClusterZFSProvision(ctx context.Context, s *Store, cmd protocol.Command, background bool) (protocol.Result, error) {
	clusterZFSRunMu.Lock()
	defer clusterZFSRunMu.Unlock()
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	refuse := func(msg string) (protocol.Result, error) {
		result.Error = msg
		return result, nil
	}
	attention := func(msg string, err error) (protocol.Result, error) {
		result.Status, result.Error = "needs_attention", msg
		return result, err
	}
	request, err := zfsPoolRequest(cmd, s.State)
	if err != nil {
		return refuse(err.Error())
	}
	clusterZFSMu.Lock()
	state, err := loadClusterZFS(s)
	clusterZFSMu.Unlock()
	if err != nil {
		return attention(err.Error(), err)
	}
	op, found := state.Operations[cmd.OperationID]
	if found {
		if !sameZFSProvisionReplay(cmd.OperationID, op, request) {
			return refuse("This request reuses the ID of a different ZFS request.")
		}
		request.RepositoryID = op.RepositoryID
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		if found {
			result.Status = "needs_attention"
		}
		return refuse("Only the cluster master can create ZFS storage.")
	}
	ready := func(hostID string) bool {
		member, ok := clusterMemberByID(membership, hostID)
		return ok && member.Status == "ready" && member.Generation == membership.Generation
	}
	if !found {
		for _, host := range request.Hosts {
			if !ready(host.HostID) {
				return refuse("The selected host is not a ready host in this cluster.")
			}
		}
		if err := validateClusterZFSNewOp(state, request); err != nil {
			return refuse(err.Error())
		}
		// Every selected host, and a master holding only the record, must be able to boot
		// OpenZFS from every slot before any disk is journaled.
		if !slices.ContainsFunc(request.Hosts, func(h protocol.ZFSProvisionHost) bool { return h.HostID == s.State.HostID }) {
			if err := checkLocalBuiltInZFSBootSlots(ctx); err != nil {
				return refuse(zfsNamedHost("cluster master ", s.State.HostID, err.Error()))
			}
		}
		for _, host := range request.Hosts {
			if err := clusterZFSCheckHostBuiltIn(ctx, s, membership, host.HostID); err != nil {
				return refuse(err.Error())
			}
		}
		if err := reserveLocalBuiltInZFS(ctx); err != nil {
			return refuse(zfsNamedHost("cluster master ", s.State.HostID, err.Error()))
		}
		// Lifecycle rename and detach hold clusterZFSMu without clusterZFSRunMu, so validate again.
		var invalid error
		clusterZFSMu.Lock()
		state, err = loadClusterZFS(s)
		if err == nil {
			if invalid = validateClusterZFSNewOp(state, request); invalid == nil {
				if request.RepositoryID == "" {
					request.RepositoryID = zfsRepositoryID(cmd.OperationID)
				}
				op = zfsPoolOperation{Request: request, RepositoryID: request.RepositoryID, Outcomes: map[string]protocol.ZFSProvisionHostResult{}}
				state.Operations[cmd.OperationID] = op
				err = saveClusterZFS(s, state)
			}
		}
		clusterZFSMu.Unlock()
		if invalid != nil {
			return refuse(invalid.Error())
		}
		if err != nil {
			return attention(err.Error(), err)
		}
	}
	var pending []protocol.ZFSProvisionHost
	for _, host := range request.Hosts {
		if op.Outcomes[host.HostID].Status == "succeeded" {
			continue
		}
		pending = append(pending, host)
	}
	if found && len(pending) > 0 {
		if err := reserveLocalBuiltInZFS(ctx); err != nil {
			result.Status = "needs_attention"
			result.Error = zfsNamedHost("cluster master ", s.State.HostID, err.Error())
			if background {
				return result, err
			}
			return result, nil
		}
	}
	deferredErrors := map[string]string{}
	for _, host := range pending {
		if found {
			// A journal from before an upgrade must not reach a host that cannot boot OpenZFS.
			reason := "selected ZFS host is not a ready current member"
			if ready(host.HostID) {
				reason = ""
				if err := clusterZFSCheckHostBuiltIn(ctx, s, membership, host.HostID); err != nil {
					reason = err.Error()
				}
			}
			if reason != "" {
				deferredErrors[host.HostID] = reason
				if op.Outcomes[host.HostID].Error == "" {
					if op, err = persistZFSOutcome(s, cmd.OperationID, host.HostID, zfsPoolFailure(request, host, reason)); err != nil {
						return attention("The ZFS pool result could not be saved.", err)
					}
				}
				continue
			}
		}
		outcome := dispatchClusterZFSHost(ctx, s, membership, cmd.OperationID, request, host)
		if op, err = persistZFSOutcome(s, cmd.OperationID, host.HostID, outcome); err != nil {
			return attention("The ZFS pool result could not be saved.", err)
		}
	}
	result.Status = "succeeded"
	var details []string
	for _, host := range request.Hosts {
		out := op.Outcomes[host.HostID]
		if out.Status == "succeeded" {
			continue
		}
		result.Status = "needs_attention"
		if detail := cmp.Or(deferredErrors[host.HostID], out.Error); detail != "" {
			details = append(details, zfsNamedHost("", host.HostID, detail))
		}
	}
	if result.Status == "needs_attention" {
		result.Error = "one or more selected ZFS hosts need attention"
		if len(details) > 0 {
			result.Error += " (" + strings.Join(details, "; ") + ")"
		}
	}
	result.ObservedAt = time.Now().UTC()
	return result, nil
}

// ResumeClusterZFSOperations continues durable incomplete cluster operations on the
// master. It is invoked by Core's worker, not a Controller retry: the exact
// request/devices were saved before dispatch and completed hosts are skipped.
func ResumeClusterZFSOperations(ctx context.Context, s *Store) ([]protocol.Result, error) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return nil, err
	}
	clusterZFSMu.Lock()
	state, err := loadClusterZFS(s)
	clusterZFSMu.Unlock()
	if err != nil {
		return nil, err
	}
	operationIDs := make([]string, 0, len(state.Operations))
	for operationID := range state.Operations {
		operationIDs = append(operationIDs, operationID)
	}
	slices.Sort(operationIDs)
	results := make([]protocol.Result, 0, len(operationIDs))
	var lastErr error
	for _, operationID := range operationIDs {
		operation := state.Operations[operationID]
		complete := len(operation.Request.Hosts) != 0
		for _, host := range operation.Request.Hosts {
			if operation.Outcomes[host.HostID].Status != "succeeded" {
				complete = false
				break
			}
		}
		if complete {
			results = append(results, protocol.Result{OperationID: operationID, Status: "succeeded", ObservedAt: time.Now().UTC()})
			continue
		}
		request := operation.Request
		request.RepositoryID = operation.RepositoryID
		// A local failed host may be a create that never reached a tagged pool.
		// Resume only after the native receipt and live pool/dataset verify; a
		// failed storage registration by itself is never proof of a repository.
		localProof := true
		for _, host := range request.Hosts {
			if host.HostID == s.State.HostID && operation.Outcomes[host.HostID].Status != "succeeded" && !clusterZFSSucceededReceipt(ctx, s, operationID, operation.RepositoryID, request, host) {
				localProof = false
				break
			}
		}
		if !localProof {
			continue
		}
		result, executeErr := executeClusterZFSProvision(ctx, s, protocol.Command{OperationID: operationID, Kind: "storage-zfs-provision", ZFSProvision: &request}, true)
		results = append(results, result)
		if executeErr != nil {
			lastErr = executeErr
		}
	}
	return results, lastErr
}

func dispatchClusterZFSHost(ctx context.Context, s *Store, membership protocol.ClusterMembership, operationID string, request protocol.ZFSProvisionRequest, host protocol.ZFSProvisionHost) protocol.ZFSProvisionHostResult {
	if host.HostID == s.State.HostID {
		return clusterZFSExecuteLocal(ctx, s, operationID, request.RepositoryID, request, host)
	}
	member, ok := clusterMemberByID(membership, host.HostID)
	if !ok || member.PeerOrigin == "" {
		return zfsPoolFailure(request, host, "selected ZFS host is unreachable")
	}
	client, err := ClusterMemberPeerClient(s, member.PeerOrigin, host.HostID)
	if err != nil {
		return zfsPoolFailure(request, host, "selected ZFS host is unreachable")
	}
	defer client.CloseIdleConnections()
	body, _ := json.Marshal(zfsPoolPeerRequest{OperationID: operationID, RepositoryID: request.RepositoryID, Request: request, Host: host})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterZFSPath, bytes.NewReader(body))
	if err != nil {
		return zfsPoolFailure(request, host, "selected ZFS host is unreachable")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return zfsPoolFailure(request, host, "selected ZFS host is unreachable")
	}
	defer resp.Body.Close()
	var outcome protocol.ZFSProvisionHostResult
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, clusterZFSLimit)).Decode(&outcome) != nil || outcome.HostID != host.HostID || outcome.RepositoryID != request.RepositoryID {
		return zfsPoolFailure(request, host, "selected ZFS host refused provisioning")
	}
	return outcome
}

func zfsPoolFailure(request protocol.ZFSProvisionRequest, host protocol.ZFSProvisionHost, message string) protocol.ZFSProvisionHostResult {
	return protocol.ZFSProvisionHostResult{RepositoryID: request.RepositoryID, ClusterID: request.ClusterID, Name: request.Name, Scope: request.Scope, HostID: host.HostID, Layout: protocol.ZFSLayout(host.Layout, len(host.Devices)), Devices: host.Devices, Status: "needs_attention", Error: message}
}

var checkLocalZFSRuntime = vmhost.CheckZFSRuntime

var checkLocalBuiltInZFSBootSlots = func(ctx context.Context) error {
	if raw := currentImageUpdater(); raw != nil {
		updater, ok := raw.(interface {
			CheckBuiltInZFS(context.Context) error
		})
		if !ok {
			return errors.New("this host's image updater cannot verify built-in OpenZFS boot-slot compatibility")
		}
		return updater.CheckBuiltInZFS(ctx)
	}
	return nil
}

var checkLocalBuiltInZFS = func(ctx context.Context) error {
	if err := checkLocalBuiltInZFSBootSlots(ctx); err != nil {
		return err
	}
	return checkLocalZFSRuntime(ctx)
}

// reserveLocalBuiltInZFS writes this host's built-in OpenZFS marker, which refuses a later
// rollback to an image that cannot import the pool.
var reserveLocalBuiltInZFS = func(ctx context.Context) error {
	raw := currentImageUpdater()
	if raw == nil {
		return nil
	}
	updater, ok := raw.(interface {
		PrepareBuiltInZFS(context.Context) error
	})
	if !ok {
		return errors.New("this host's image updater cannot reserve built-in OpenZFS boot-slot compatibility")
	}
	return updater.PrepareBuiltInZFS(ctx)
}

var zfsValidateLocalDevices = func(ctx context.Context, p *vmhost.ZFSProvisioner, operationID, repositoryID string, host protocol.ZFSProvisionHost) error {
	return p.ValidateDevices(ctx, operationID, repositoryID, host)
}

// executeClusterZFSLocal provisions this host's share.
func executeClusterZFSLocal(ctx context.Context, s *Store, operationID, repositoryID string, request protocol.ZFSProvisionRequest, host protocol.ZFSProvisionHost) protocol.ZFSProvisionHostResult {
	provisioner := vmhost.NewZFSProvisioner(filepath.Join(s.dir, "zfs/provision"))
	if !provisioner.HasSucceededZFSProvision(ctx, operationID, repositoryID, request, host) {
		// Validate before reserving so a refused request never raises the rollback floor.
		if !provisioner.CanResumeZFSProvision(ctx, operationID, repositoryID, request, host) {
			if err := zfsValidateLocalDevices(ctx, provisioner, operationID, repositoryID, host); err != nil {
				return zfsPoolFailure(request, host, err.Error())
			}
		}
		if err := reserveLocalBuiltInZFS(ctx); err != nil {
			return zfsPoolFailure(request, host, err.Error())
		}
	}
	outcome, _ := provisioner.Provision(ctx, operationID, repositoryID, request, host)
	if outcome.Status != "succeeded" {
		return outcome
	}
	if outcome.PoolGUID == "" || outcome.DatasetGUID == "" {
		outcome.Status, outcome.Error = "needs_attention", "The ZFS storage was created but could not be identified afterwards."
		return outcome
	}
	registration := vmhost.ZFSProvisionStorage(repositoryID, request.ClusterID, s.State.HostID, request.Name)
	registration.ZFSScope = request.Scope
	regCtx := vmhost.WithExpectedStorageIdentity(vmhost.WithZFSProvisionRegistrationRetry(ctx), protocol.StorageIdentity{
		ZFS: &protocol.ZFSStorageIdentity{PoolGUID: outcome.PoolGUID, DatasetGUID: outcome.DatasetGUID},
	})
	registered, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Execute(regCtx, protocol.Command{OperationID: zfsRegistrationOperationID(repositoryID), Kind: "storage-register", Storage: &registration}, nil)
	if err != nil || registered.Status != "succeeded" {
		outcome.Status, outcome.Error = "needs_attention", "The ZFS storage was created, but adding it as a repository did not finish."
	}
	return outcome
}

// ClusterZFSHandler is member-only and accepts only the current master certificate.
func ClusterZFSHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterMaster(s, r); err != nil {
			http.Error(w, "ZFS peer rejected", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == clusterZFSPath+"/check" {
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if err := checkLocalBuiltInZFS(r.Context()); err != nil {
				http.Error(w, err.Error(), http.StatusPreconditionFailed)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/access") {
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			repositoryID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, clusterZFSPath+"/"), "/access")
			if repositoryID == "" || strings.Contains(repositoryID, "/") {
				http.Error(w, "invalid ZFS repository", http.StatusBadRequest)
				return
			}
			managed, _ := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(r.Context())
			// The journal holds access as it was at registration. Answer with the live
			// observation, as this host's own report does, or the master sees it go stale.
			if monitor := s.storageMonitor.Load(); monitor != nil {
				managed.Storage = monitor.Overlay(managed.Storage)
			}
			for _, entry := range managed.Storage {
				if entry.ID == repositoryID && entry.ZFSProvisioned && entry.Identity.ZFS != nil {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(zfsHostAccess(s.State.HostID, entry))
					return
				}
			}
			http.Error(w, "ZFS repository unavailable", http.StatusConflict)
			return
		}
		if r.URL.Path != clusterZFSPath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var request zfsPoolPeerRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, clusterZFSLimit))
		if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF || request.OperationID == "" || request.RepositoryID == "" || protocol.ValidateZFSProvision(request.Request) != nil || request.Request.RepositoryID != request.RepositoryID || request.Request.ClusterID != s.State.ClusterID || request.Host.HostID != s.State.HostID {
			http.Error(w, "invalid ZFS provision", http.StatusBadRequest)
			return
		}
		matched := false
		for _, host := range request.Request.Hosts {
			if reflect.DeepEqual(host, request.Host) {
				matched = true
				break
			}
		}
		if !matched {
			http.Error(w, "selected ZFS host does not match request", http.StatusBadRequest)
			return
		}
		outcome := clusterZFSExecuteLocal(r.Context(), s, request.OperationID, request.RepositoryID, request.Request, request.Host)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(outcome)
	})
}
