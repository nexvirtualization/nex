// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"net/http"
	"strings"
	"sync"
	"time"
)

type storageDiscoveryPending struct {
	request    protocol.StorageDiscoveryRequest
	result     chan protocol.StorageDiscoveryResult
	dispatched bool
}
type storageDiscoveryBroker struct {
	mu      sync.Mutex
	pending map[string]storageDiscoveryPending
}

var storageDiscoveryBrokers sync.Map // map[*Controller]*storageDiscoveryBroker; transient only
func (c *Controller) discoveryBroker() *storageDiscoveryBroker {
	v, _ := storageDiscoveryBrokers.LoadOrStore(c, &storageDiscoveryBroker{pending: map[string]storageDiscoveryPending{}})
	return v.(*storageDiscoveryBroker)
}
func (c *Controller) takeStorageDiscoveries(host string) []protocol.StorageDiscoveryRequest {
	b := c.discoveryBroker()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []protocol.StorageDiscoveryRequest
	for id, pending := range b.pending {
		if pending.request.HostID == host && !pending.dispatched {
			request := pending.request // the only outbound copy may carry credentials
			pending.request.Credentials = nil
			out = append(out, request)
			pending.dispatched = true
			b.pending[id] = pending
		}
	}
	return out
}
func (c *Controller) completeStorageDiscoveries(host string, results []protocol.StorageDiscoveryResult) {
	b := c.discoveryBroker()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, result := range results {
		pending, ok := b.pending[result.RequestID]
		if !ok || result.HostID != host || result.HostID != pending.request.HostID || result.ClusterID != pending.request.ClusterID {
			continue
		}
		if protocol.ValidateStorageDiscoveryResult(result) != nil {
			result = protocol.StorageDiscoveryResult{RequestID: result.RequestID, ClusterID: result.ClusterID, HostID: result.HostID, Status: "failed", Error: "storage discovery is unavailable", ObservedAt: result.ObservedAt}
		}
		if ch := pending.result; ch != nil {
			select {
			case ch <- result:
			default:
			}
			delete(b.pending, result.RequestID)
		}
	}
}
func (c *Controller) discoverStorage(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var request protocol.StorageDiscoveryRequest
	if !decode(w, r, &request) {
		return
	}
	if err := protocol.ValidateStorageDiscovery(request); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if err = c.managedHost(tx, request.ClusterID, request.HostID); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if request.Kind == protocol.StorageKindISCSI {
		if err = c.iscsiStorageHost(tx, request.ClusterID, request.HostID); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
	}
	if request.TargetIQN != "" && !hostHasCapability(tx, request.HostID, protocol.ISCSIInspectCapability) {
		fail(w, http.StatusConflict, "this host's iSCSI tools are unavailable, so it cannot inspect a chosen target")
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	b := c.discoveryBroker()
	result := make(chan protocol.StorageDiscoveryResult, 1)
	b.mu.Lock()
	if _, exists := b.pending[request.RequestID]; exists {
		b.mu.Unlock()
		fail(w, http.StatusConflict, "storage discovery request is already active")
		return
	}
	b.pending[request.RequestID] = storageDiscoveryPending{request: request, result: result}
	b.mu.Unlock()
	c.wakes.notify(request.HostID)
	defer func() {
		b.mu.Lock()
		delete(b.pending, request.RequestID)
		b.mu.Unlock()
	}()
	select {
	case found := <-result:
		write(w, http.StatusOK, found)
	case <-r.Context().Done():
		return
	case <-time.After(30 * time.Second):
		write(w, http.StatusGatewayTimeout, protocol.StorageDiscoveryResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "stale", Error: "the host did not finish scanning for storage in time", ObservedAt: time.Now().UTC()})
	}
}

type storageRegisterRequest struct {
	RequestID           string                 `json:"request_id"`
	ClusterID           string                 `json:"cluster_id"`
	HostID              string                 `json:"host_id"`
	Name                string                 `json:"name"`
	Path                string                 `json:"path,omitempty"`
	Kind                string                 `json:"kind,omitempty"`
	Source              protocol.StorageSource `json:"source,omitempty"`
	CredentialReceipt   string                 `json:"credential_receipt,omitempty"`
	CredentialRequestID string                 `json:"credential_request_id,omitempty"`
	// Initialization asks Core to erase the selected iSCSI LUN and create its shared volume group.
	Initialization *protocol.StorageInitializationRequest `json:"initialization,omitempty"`
	// Import asks Core to attach the Nex shared volume group already on the selected LUN.
	Import *protocol.StorageImportRequest `json:"import,omitempty"`
}

func (c *Controller) iscsiStorageHost(tx *sql.Tx, cluster, host string) error {
	var master string
	if tx.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", cluster).Scan(&master) != nil || master != host {
		return fmt.Errorf("iSCSI operations require the cluster master")
	}
	if !hostHasCapability(tx, host, protocol.ISCSISharedLVMCapability) {
		return fmt.Errorf("the cluster master has not finished enabling shared iSCSI storage support; Nex Core downloads and enables it automatically once the host can reach its update server, so try again in a few minutes, or check the host's update status if this persists")
	}
	return nil
}

// storageImportHost admits a registration that imports existing storage: for an NFS or SMB
// share its host is the cluster master, whose Core keeps the repository's recovery record and
// imports its VMs. A local directory or ZFS pool is imported on the host its disks are attached
// to, which may be a member; iSCSI is checked with the cluster master's other iSCSI rules.
func (c *Controller) storageImportHost(tx *sql.Tx, s protocol.StorageRegistration, cluster, host string) error {
	if k := s.StorageKind(); k != protocol.StorageKindNFS && k != protocol.StorageKindSMB {
		return nil
	}
	var master string
	if tx.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", cluster).Scan(&master) != nil || master != host {
		return fmt.Errorf("importing existing storage requires the cluster master")
	}
	return nil
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func storageRegistrationKey(storage protocol.StorageRegistration) string {
	if storage.StorageKind() == protocol.StorageKindLocal {
		return "path:" + storage.Path
	}
	identitySet := storage.Identity.Local != nil || storage.Identity.NFS != nil || storage.Identity.ZFS != nil || storage.Identity.SMB != nil || storage.Identity.ISCSI != nil
	b, _ := json.Marshal(storage.Identity)
	if !identitySet {
		b, _ = json.Marshal(storage.Source)
	}
	return "storage:" + storage.StorageKind() + ":" + string(b)
}

// storageReadyForWrite keeps path-only local registrations (Core's default storage) usable while
// refusing a typed repository Core currently reports as unavailable or incapable of holding VM disks.
func storageReadyForWrite(cmd protocol.Command) error {
	if cmd.Storage == nil || cmd.Storage.Kind == "" {
		return nil
	}
	s := cmd.Storage
	if s.Tombstone || !s.Access.Writable || !s.Capabilities.VMDisk {
		return fmt.Errorf("storage repository is not writable for VM disks")
	}
	return nil
}

func (c *Controller) registerStorage(w http.ResponseWriter, r *http.Request, user string) {
	var v storageRegisterRequest
	if !decode(w, r, &v) {
		return
	}
	v.Name = strings.TrimSpace(v.Name)
	if !nameValid(v.RequestID) || !nameValid(v.ClusterID) || !nameValid(v.HostID) || !nameValid(v.Name) || (v.CredentialReceipt != "" && !identifierValid(v.CredentialReceipt)) || (v.CredentialRequestID != "" && !nameValid(v.CredentialRequestID)) {
		fail(w, http.StatusBadRequest, "name, cluster_id, host_id and stable request_id required")
		return
	}
	if (v.CredentialReceipt == "") != (v.CredentialRequestID == "") || (v.CredentialRequestID != "" && v.CredentialRequestID != v.RequestID) {
		fail(w, http.StatusBadRequest, "credential receipt must be bound to this registration request_id")
		return
	}
	s := protocol.StorageRegistration{ClusterID: v.ClusterID, HostID: v.HostID, Name: v.Name, Path: v.Path, Kind: v.Kind, Source: v.Source, CredentialReceipt: v.CredentialReceipt, CredentialRequestID: v.CredentialRequestID}
	err := protocol.ValidateStorageRegistrationRequest(s, v.Initialization, v.Import)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, v.RequestID, "storage-register", v) {
		return
	}
	if err = c.managedHost(tx, v.ClusterID, v.HostID); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if v.Initialization != nil && !hostHasCapability(tx, v.HostID, protocol.ISCSIInitializeCapability) {
		fail(w, http.StatusConflict, "this host's iSCSI tools are unavailable, so it cannot initialize a LUN")
		return
	}
	if v.Import != nil {
		if err = c.storageImportHost(tx, s, v.ClusterID, v.HostID); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
	}
	if s.StorageKind() == protocol.StorageKindISCSI {
		if err = c.iscsiStorageHost(tx, v.ClusterID, v.HostID); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		if s.Source.ISCSI.Multipath() && !hostHasCapability(tx, v.HostID, protocol.ISCSIMultipathCapability) {
			fail(w, http.StatusConflict, "the cluster master's multipath tools are unavailable")
			return
		}
	}
	opID := random()
	s.OperationID, s.Status = opID, "queued"
	cmd := protocol.Command{OperationID: opID, Kind: "storage-register", Storage: &s, StorageInitialization: v.Initialization, StorageImport: v.Import}
	// Core allocates the repository ID. This synthetic row only retains the request until
	// the Core journal projection arrives and is never returned as a repository. If Core
	// refuses the request the row stays only as the replay record and is not listed.
	rowID := "pending-storage-" + opID
	op, err := c.saveResource(tx, user, requestCredential(r), v.RequestID, v.ClusterID, v.HostID, v.Name, rowID, cmd, v)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the registration")
		return
	}
	write(w, http.StatusCreated, resourceResponse(cmd, op))
}

type zfsProvisionAPIRequest struct {
	RequestID    string                      `json:"request_id"`
	RepositoryID string                      `json:"repository_id,omitempty"`
	Name         string                      `json:"name"`
	ClusterID    string                      `json:"cluster_id"`
	Scope        string                      `json:"scope"`
	Hosts        []protocol.ZFSProvisionHost `json:"hosts"`
}

// zfsProvisionMaster sends the durable request only to the cluster master. Core owns the
// repository ID and executes selected member work over its authenticated peer channel.
func (c *Controller) zfsProvisionMaster(tx *sql.Tx, cluster string) (string, error) {
	var host string
	if err := tx.QueryRow(`SELECT master_host_id FROM clusters WHERE id=?`, cluster).Scan(&host); err != nil {
		return "", fmt.Errorf("cluster not found")
	}
	if err := c.managedHost(tx, cluster, host); err != nil {
		return "", err
	}
	return host, nil
}

func (c *Controller) provisionZFSStorage(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body zfsProvisionAPIRequest
	if !decode(w, r, &body) {
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	request := protocol.ZFSProvisionRequest{RepositoryID: body.RepositoryID, Name: body.Name, ClusterID: body.ClusterID, Scope: body.Scope, Hosts: body.Hosts}
	if !nameValid(body.RequestID) || !nameValid(body.Name) || !nameValid(body.ClusterID) {
		fail(w, http.StatusBadRequest, "name, cluster_id and stable request_id required")
		return
	}
	if err := protocol.ValidateZFSProvision(request); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "storage-zfs-provision", body) {
		return
	}
	master, err := c.zfsProvisionMaster(tx, body.ClusterID)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	// Core still decides the provisioning itself; refusing a stale or incapable selected
	// host here only turns a delayed needs_attention into an immediate answer.
	for _, selected := range request.Hosts {
		if err := c.managedHost(tx, request.ClusterID, selected.HostID); err != nil {
			fail(w, http.StatusConflict, "selected host must be fresh, active and in the selected cluster")
			return
		}
	}
	opID := random()
	cmd := protocol.Command{OperationID: opID, Kind: "storage-zfs-provision", ZFSProvision: &request}
	// This row is only the Controller's idempotent request/operation relay. Core's master
	// journal and its inventory projection remain the sole repository record.
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, body.ClusterID, master, body.Name, "pending-zfs-provision-"+opID, cmd, body)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the ZFS request")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

type storageLifecycleAPIRequest struct {
	RequestID          string                        `json:"request_id"`
	ClusterID          string                        `json:"cluster_id"`
	HostID             string                        `json:"host_id"`
	ExpectedGeneration uint64                        `json:"expected_generation,omitempty"`
	Registration       *protocol.StorageRegistration `json:"registration,omitempty"`
	CredentialReceipt  string                        `json:"credential_receipt,omitempty"`
}

func (c *Controller) updateStorage(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.storageLifecycle(w, r, user, "update")
}
func (c *Controller) recheckStorage(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.storageLifecycle(w, r, user, "recheck")
}
func (c *Controller) detachStorage(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.storageLifecycle(w, r, user, "detach")
}

func (c *Controller) storageLifecycle(w http.ResponseWriter, r *http.Request, user, action string) {
	var body storageLifecycleAPIRequest
	if !decode(w, r, &body) {
		return
	}
	id := r.PathValue("id")
	if !identifierValid(id) || !nameValid(body.RequestID) || !nameValid(body.ClusterID) || !nameValid(body.HostID) || (body.CredentialReceipt != "" && !identifierValid(body.CredentialReceipt)) {
		fail(w, http.StatusBadRequest, "repository, cluster_id, host_id and stable request_id required")
		return
	}
	if body.Registration != nil {
		body.Registration.ID = "" // repository identity always stays Core-owned.
		body.Registration.ClusterID, body.Registration.HostID = body.ClusterID, body.HostID
	}
	v := protocol.StorageLifecycleRequest{Action: action, RepositoryID: id, ClusterID: body.ClusterID, HostID: body.HostID, ExpectedGeneration: body.ExpectedGeneration, Registration: body.Registration, CredentialReceipt: body.CredentialReceipt}
	if err := protocol.ValidateStorageLifecycle(v); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "storage-"+action, body) {
		return
	}
	if err = c.managedHost(tx, body.ClusterID, body.HostID); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	var raw, status string
	if err = tx.QueryRow("SELECT r.command,o.status FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id=? AND r.kind='storage-register' AND r.cluster_id=? AND r.host_id=?", id, body.ClusterID, body.HostID).Scan(&raw, &status); err != nil || status != "succeeded" {
		fail(w, http.StatusNotFound, "storage repository is not adopted on this host")
		return
	}
	var registered protocol.Command
	if json.Unmarshal([]byte(raw), &registered) != nil || registered.Storage == nil || registered.Storage.Generation != body.ExpectedGeneration {
		fail(w, http.StatusConflict, "storage repository generation changed; recheck and retry")
		return
	}
	if action == "update" {
		if err = protocol.ValidateStorageUpdate(*registered.Storage, v); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if registered.Storage.StorageKind() == protocol.StorageKindISCSI {
		if err = c.iscsiStorageHost(tx, body.ClusterID, body.HostID); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
	}
	opID := random()
	cmd := protocol.Command{OperationID: opID, Kind: "storage-" + action, StorageLifecycle: &v}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, body.ClusterID, body.HostID, registered.Storage.Name, "storage-operation-"+opID, cmd, body)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "storage operation failed")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

type storageImportVMsAPIRequest struct {
	RequestID              string            `json:"request_id"`
	ClusterID              string            `json:"cluster_id"`
	NetworkMap             map[string]string `json:"network_map,omitempty"`
	Placement              string            `json:"placement,omitempty"`
	HostMap                map[string]string `json:"host_map,omitempty"`
	AllowUnrecordedVolumes []string          `json:"allow_unrecorded_volumes,omitempty"`
	SnapshotSettlements    map[string]string `json:"snapshot_settlements,omitempty"`
}

// importStorageVMs implements POST /api/v1/storage/{id}/import-vms: it asks the cluster master's
// Core to import the VMs still awaiting in a repository's recovery record with the operator's
// placement. Core places the VMs, and refuses a repository that keeps no record; the Controller
// only relays the request.
func (c *Controller) importStorageVMs(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body storageImportVMsAPIRequest
	if !decode(w, r, &body) {
		return
	}
	v := protocol.StorageImportVMsRequest{StorageID: r.PathValue("id"), NetworkMap: body.NetworkMap, Placement: body.Placement,
		HostMap: body.HostMap, AllowUnrecordedVolumes: body.AllowUnrecordedVolumes, SnapshotSettlements: body.SnapshotSettlements}
	// The replay record binds the request to its repository, which the body does not name.
	payload := struct {
		storageImportVMsAPIRequest
		StorageID string `json:"storage_id"`
	}{body, v.StorageID}
	if !identifierValid(v.StorageID) || !nameValid(body.RequestID) || !nameValid(body.ClusterID) {
		fail(w, http.StatusBadRequest, "repository, cluster_id and stable request_id required")
		return
	}
	if err := v.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "storage-import-vms", payload) {
		return
	}
	var master string
	if err = tx.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", body.ClusterID).Scan(&master); err != nil {
		fail(w, http.StatusNotFound, "cluster not found")
		return
	}
	var raw, status string
	if err = tx.QueryRow("SELECT r.command,o.status FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id=? AND r.kind='storage-register' AND r.cluster_id=?", v.StorageID, body.ClusterID).Scan(&raw, &status); err != nil || status != "succeeded" {
		fail(w, http.StatusNotFound, "storage repository is not registered in this cluster")
		return
	}
	var registered protocol.Command
	if json.Unmarshal([]byte(raw), &registered) != nil || registered.Storage == nil {
		fail(w, http.StatusNotFound, "storage repository is not registered in this cluster")
		return
	}
	if err = c.managedHost(tx, body.ClusterID, master); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if protocol.IsSharedLVM(*registered.Storage) {
		if err = c.iscsiStorageHost(tx, body.ClusterID, master); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
	}
	opID := random()
	cmd := protocol.Command{OperationID: opID, Kind: "storage-import-vms", StorageImportVMs: &v}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, body.ClusterID, master, registered.Storage.Name, "storage-operation-"+opID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "storage operation failed")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

const storageProjectionCollision = "this repository ID is already registered in another cluster on this Controller; remove it there before importing it here"

// mirrorStorageProjection refreshes the Controller's disposable projection from Core's journal.
func (c *Controller) mirrorStorageProjection(tx *sql.Tx, cluster, host string, storage protocol.StorageRegistration) error {
	if storage.Tombstone {
		_, err := tx.Exec("DELETE FROM managed_resources WHERE id=? AND kind='storage-register' AND cluster_id=? AND host_id=?", storage.ID, cluster, host)
		return err
	}
	storage.ClusterID, storage.HostID = cluster, host
	storage.CredentialReceipt, storage.CredentialRequestID = "", ""
	if err := protocol.ValidateStoredStorageRegistration(storage, false); err != nil {
		// Version-one local records have no generation and remain supported during adoption.
		if storage.Kind != "" || !storagePathValid(storage.Path) || !nameValid(storage.Name) {
			return err
		}
	}
	var opID, owner, ownerHost string
	err := tx.QueryRow("SELECT operation_id,cluster_id,host_id FROM managed_resources WHERE id=? AND kind='storage-register'", storage.ID).Scan(&opID, &owner, &ownerHost)
	if err == nil && owner != cluster && ownerHost != host {
		// Repository IDs are global here, and an imported repository keeps the ID its manifest
		// recorded, so another cluster's host can report an ID this Controller still projects under
		// the cluster that held it first. A host joining another cluster carries its own repositories
		// with it, but a different host's claim is not the Controller's to decide: leave the
		// projection with its cluster instead of re-homing it on every report, and say why the
		// reporting cluster's own registration did not complete.
		_, err = tx.Exec("UPDATE operations SET status='needs_attention',error=?,updated_at=? WHERE id=? AND host_id=? AND kind='storage-register'",
			storageProjectionCollision, stamp(), storage.OperationID, host)
		return err
	}
	if err == sql.ErrNoRows && storage.OperationID != "" {
		// A successful registration replaces its Controller-only pending request row.
		err = tx.QueryRow("SELECT operation_id FROM managed_resources WHERE operation_id=? AND kind='storage-register'", storage.OperationID).Scan(&opID)
		if err == nil {
			if _, err = tx.Exec("UPDATE managed_resources SET id=? WHERE operation_id=?", storage.ID, opID); err != nil {
				return err
			}
		}
	}
	if err == nil {
		storage.OperationID, storage.Status, storage.Error = opID, "succeeded", ""
		command, commandErr := json.Marshal(protocol.Command{OperationID: opID, Kind: "storage-register", Storage: &storage})
		if commandErr != nil {
			return fmt.Errorf("storage projection encoding failed")
		}
		if _, err = tx.Exec("UPDATE managed_resources SET cluster_id=?,host_id=?,name=?,command=? WHERE id=? AND kind='storage-register'", cluster, host, storage.Name, string(command), storage.ID); err != nil {
			return err
		}
		// A fresh Core registration restores this disposable projection. This is
		// the registration mirror's status, distinct from any prior provision
		// operation result, which remains Core-owned under its original ID.
		_, err = tx.Exec("UPDATE operations SET status='succeeded',error='',updated_at=? WHERE id=? AND status='needs_attention'", stamp(), opID)
		return err
	}
	if err != sql.ErrNoRows {
		return err
	}
	// Controller projections could be removed while retaining their
	// successful adopt-storage operation. A later Core report must reconnect that
	// exact host-scoped operation rather than inserting the same request ID again.
	adoptRequestID := "adopt-storage:" + host + ":" + storage.ID
	if err = tx.QueryRow("SELECT id FROM operations WHERE request_id=? AND host_id=? AND kind='storage-register'", adoptRequestID, host).Scan(&opID); err == nil {
		storage.OperationID, storage.Status, storage.Error = opID, "succeeded", ""
		command, commandErr := json.Marshal(protocol.Command{OperationID: opID, Kind: "storage-register", Storage: &storage})
		if commandErr != nil {
			return fmt.Errorf("storage projection encoding failed")
		}
		payload := storageRegisterRequest{RequestID: adoptRequestID, ClusterID: cluster, HostID: host, Name: storage.Name, Path: storage.Path, Kind: storage.Kind, Source: storage.Source}
		body, payloadErr := json.Marshal(payload)
		if payloadErr != nil {
			return fmt.Errorf("storage projection encoding failed")
		}
		if _, err = tx.Exec("INSERT INTO managed_resources VALUES(?,?,?,?,?,?,?,?,?)", storage.ID, "storage-register", cluster, host, storage.Name, adoptRequestID, string(body), string(command), opID); err != nil {
			return err
		}
		_, err = tx.Exec("UPDATE operations SET status='succeeded',error='',updated_at=? WHERE id=?", stamp(), opID)
		return err
	}
	if err != sql.ErrNoRows {
		return err
	}
	opID = random()
	storage.OperationID, storage.Status, storage.Error = opID, "succeeded", ""
	cmd := protocol.Command{OperationID: opID, Kind: "storage-register", Storage: &storage}
	payload := storageRegisterRequest{RequestID: adoptRequestID, ClusterID: cluster, HostID: host, Name: storage.Name, Path: storage.Path, Kind: storage.Kind, Source: storage.Source}
	_, err = c.saveResourceStatus(tx, "system", "", payload.RequestID, cluster, host, storage.Name, storage.ID, "succeeded", cmd, payload)
	return err
}

// reconcileZFSStorageProjections marks only disposable master mirrors that a
// current master inventory no longer claims as unusable. ZFS provision outcomes
// alone are not a registration: a failed create can retain an outcome while no
// usable dataset or managed storage record exists on Core. Keep the mirror row
// so a later authoritative registration can refresh it without colliding with
// its retained adoption request/operation history.
func (c *Controller) reconcileZFSStorageProjections(tx *sql.Tx, cluster, host string, observed []protocol.StorageRegistration, checks []protocol.Check) error {
	var master string
	if err := tx.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", cluster).Scan(&master); err != nil || master != host {
		return err
	}
	// An empty projection proves removal only when Core could read its complete
	// managed journal. A failed or unavailable journal can omit valid records;
	// keep the prior mirror in that case, where target admission still requires
	// a fresh native access observation.
	journalHealthy := false
	for _, check := range checks {
		if check.Name == "managed-journal" && (check.Status == "healthy" || check.Status == "passed") {
			journalHealthy = true
			break
		}
	}
	if !journalHealthy {
		return nil
	}
	present := make(map[string]bool, len(observed))
	for _, storage := range observed {
		present[storage.ID] = true
	}
	rows, err := tx.Query("SELECT r.id,r.command FROM managed_resources r WHERE r.cluster_id=? AND r.kind='storage-register'", cluster)
	if err != nil {
		return err
	}
	defer rows.Close()
	type staleProjection struct {
		id      string
		command protocol.Command
	}
	stale := []staleProjection{}
	for rows.Next() {
		var id, raw string
		if err = rows.Scan(&id, &raw); err != nil {
			return err
		}
		var command protocol.Command
		if json.Unmarshal([]byte(raw), &command) == nil && command.Storage != nil && command.Storage.ZFSProvisioned && !present[id] {
			stale = append(stale, staleProjection{id: id, command: command})
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for _, stale := range stale {
		storage := stale.command.Storage
		storage.Status, storage.Error = "unknown", "the host does not report this ZFS repository"
		storage.Capabilities.VMDisk, storage.Capabilities.ISO = false, false
		storage.Access.Readable, storage.Access.Writable = false, false
		storage.Access.Error = storage.Error
		storage.ZFSHostAccess = nil
		command, marshalErr := json.Marshal(stale.command)
		if marshalErr != nil {
			return marshalErr
		}
		if _, err = tx.Exec("UPDATE managed_resources SET command=? WHERE id=? AND kind='storage-register' AND cluster_id=?", string(command), stale.id, cluster); err != nil {
			return err
		}
		if _, err = tx.Exec("UPDATE operations SET status='needs_attention',error=?,updated_at=? WHERE id=(SELECT operation_id FROM managed_resources WHERE id=? AND kind='storage-register' AND cluster_id=?)", storage.Error, stamp(), stale.id, cluster); err != nil {
			return err
		}
	}
	return nil
}

func hostHasCapability(tx *sql.Tx, host, capability string) bool {
	var raw string
	var capabilities []string
	return tx.QueryRow("SELECT capabilities FROM host_capabilities WHERE host_id=?", host).Scan(&raw) == nil && json.Unmarshal([]byte(raw), &capabilities) == nil && contains(capabilities, capability)
}

// abandonStorageInitialization implements POST /api/v1/storage/abandon-initialization: it asks
// the cluster master's Core to release an iSCSI initialization that needs attention.
// request_id is Core's storage-register operation ID, including after Controller replacement.
// Core's journal and device ownership proof decide admission, never a Controller operation row.
func (c *Controller) abandonStorageInitialization(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID string `json:"request_id"`
		ClusterID string `json:"cluster_id"`
		HostID    string `json:"host_id"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !nameValid(body.RequestID) || !nameValid(body.ClusterID) || !nameValid(body.HostID) {
		fail(w, http.StatusBadRequest, "request_id of the initialization, cluster_id and host_id required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if err = c.managedHost(tx, body.ClusterID, body.HostID); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if !hostHasCapability(tx, body.HostID, protocol.ISCSIInitializeCapability) {
		fail(w, http.StatusConflict, "this host's iSCSI tools are unavailable, so it cannot initialize a LUN")
		return
	}
	if err = c.iscsiStorageHost(tx, body.ClusterID, body.HostID); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	result, ok := c.relayClusterRequest(w, r, protocol.ClusterRequest{RequestID: body.RequestID, ClusterID: body.ClusterID, HostID: body.HostID, Action: "storage-abandon-initialization"})
	if ok {
		write(w, http.StatusOK, result)
	}
}
