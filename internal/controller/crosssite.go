// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Moving a VM to a host of another cluster is Core work done by two cluster masters: the
// destination master reserves the arrival and issues a single-use credential, and the source
// master shuts the VM down, sends the disks host to host and hands ownership over. The
// Controller authenticates the operator, brokers the preflight and the credential through memory
// for one round trip each, relays the durable commands to the source master and shows what the
// masters report. It computes no mapping, estimate or refusal. A fresh Controller reads every
// move, including one in progress, from the masters' next reports.

type crossSiteRequest struct {
	DestinationHostID string            `json:"destination_host_id"`
	StorageMap        map[string]string `json:"storage_map,omitempty"`
	NetworkMap        map[string]string `json:"network_map,omitempty"`
}

type crossSiteMigrateRequest struct {
	RequestID string `json:"request_id"`
	crossSiteRequest
}

// crossSitePayload is the replay record. It holds no credential: the destination's token rides
// only in the command delivered to the source master.
type crossSitePayload struct {
	VMID string `json:"vm_id"`
	crossSiteMigrateRequest
}

// crossSiteCommandPayload is the replay record of a cancel or a source copy removal.
type crossSiteCommandPayload struct {
	SourceClusterID string `json:"source_cluster_id"`
	OperationID     string `json:"operation_id"`
	VMID            string `json:"vm_id"`
	RequestID       string `json:"request_id"`
}

// storedCrossSiteCommand keeps the delivery window of the credential beside the command, as
// storedClusterJoinCommand does for an invitation.
type storedCrossSiteCommand struct {
	protocol.Command
	TransferExpiresAt *time.Time `json:"transfer_expires_at,omitempty"`
}

// crossSiteScrubbed reports a move command whose destination credential has been removed.
func crossSiteScrubbed(cmd protocol.Command) bool {
	accept := crossSiteAccept(cmd)
	return accept != nil && accept.Control.Token == "" && accept.Receiver.Token == ""
}

func crossSiteAccept(cmd protocol.Command) *protocol.CrossSiteAccept {
	if cmd.Kind != protocol.CrossSiteKindMigrate || cmd.Cluster == nil || cmd.Cluster.CrossSite == nil {
		return nil
	}
	return cmd.Cluster.CrossSite.Accept
}

type crossSiteEnds struct {
	vmCluster, vmMaster, destCluster, destMaster string
}

func crossSiteMapsValid(maps ...map[string]string) bool {
	for _, m := range maps {
		if len(m) > 64 {
			return false
		}
		for from, to := range m {
			if !nameValid(from) || !nameValid(to) {
				return false
			}
		}
	}
	return true
}

// crossSiteVMCluster resolves the cluster that holds the guest VM, refusing the appliance.
func (c *Controller) crossSiteVMCluster(tx *sql.Tx, vm string) (string, int, error) {
	var appliance int
	if err := tx.QueryRow("SELECT count(*) FROM appliances WHERE id=?", vm).Scan(&appliance); err != nil {
		return "", http.StatusInternalServerError, fmt.Errorf("resource lookup failed")
	}
	if appliance > 0 {
		return "", http.StatusConflict, fmt.Errorf("the Controller appliance is managed from its host's local page, not moved here")
	}
	var cluster string
	if err := tx.QueryRow("SELECT r.cluster_id FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='vm-create' AND r.id=? AND o.status='succeeded'", vm).Scan(&cluster); err != nil {
		if err == sql.ErrNoRows {
			status, message := c.missingVM(vm)
			return "", status, errors.New(message)
		}
		return "", http.StatusInternalServerError, fmt.Errorf("resource lookup failed")
	}
	return cluster, 0, nil
}

// crossSiteEnds checks everything the Controller can see about both ends: the VM, a destination
// host of another cluster, and two fresh masters that advertise the move. Core decides the rest.
func (c *Controller) crossSiteEnds(tx *sql.Tx, vm, destHost string) (crossSiteEnds, int, error) {
	var e crossSiteEnds
	var status int
	var err error
	if e.vmCluster, status, err = c.crossSiteVMCluster(tx, vm); err != nil {
		return e, status, err
	}
	if tx.QueryRow("SELECT cluster_id FROM active_cluster_hosts WHERE id=?", destHost).Scan(&e.destCluster) != nil {
		return e, http.StatusNotFound, fmt.Errorf("destination host not found")
	}
	if e.destCluster == e.vmCluster {
		return e, http.StatusConflict, fmt.Errorf("the destination host is in the VM's own cluster; use Migrate to move it within the cluster")
	}
	if err = c.managedHost(tx, e.destCluster, destHost); err != nil {
		return e, http.StatusConflict, fmt.Errorf("the destination host must be online and reporting")
	}
	if e.vmMaster, status, err = c.freshClusterMaster(tx, e.vmCluster, "move a VM"); err != nil {
		return e, status, err
	}
	if e.destMaster, status, err = c.freshClusterMaster(tx, e.destCluster, "receive a VM"); err != nil {
		return e, status, err
	}
	return e, 0, nil
}

// relayCrossSite asks one master a brokered question and returns its validated answer. A master
// that could not answer is a bad gateway; refusals about the VM are blockers inside an answer.
func (c *Controller) relayCrossSite(w http.ResponseWriter, r *http.Request, cluster, host, action string, body protocol.CrossSiteRequest) (*protocol.CrossSiteAnswer, bool) {
	result, ok := c.relayClusterRequest(w, r, protocol.ClusterRequest{RequestID: random(), ClusterID: cluster, HostID: host, Action: action, CrossSite: &body})
	if !ok {
		return nil, false
	}
	if result.Status != "succeeded" || result.CrossSite == nil {
		refusal := result.Error
		if refusal == "" {
			refusal = "the cluster master could not answer the cross-site request"
		}
		fail(w, http.StatusBadGateway, refusal)
		return nil, false
	}
	return result.CrossSite, true
}

// sourcePreflight asks the source master about the VM and checks the answer is about it.
func (c *Controller) sourcePreflight(w http.ResponseWriter, r *http.Request, vm string, e crossSiteEnds) (*protocol.CrossSiteSourceAnswer, bool) {
	answer, ok := c.relayCrossSite(w, r, e.vmCluster, e.vmMaster, protocol.CrossSiteActionSourcePreflight, protocol.CrossSiteRequest{VMID: vm})
	if !ok {
		return nil, false
	}
	if answer.Source.ClusterID != e.vmCluster || answer.Source.VM.ID != vm {
		fail(w, http.StatusBadGateway, "the source cluster master answered for another VM")
		return nil, false
	}
	return answer.Source, true
}

func destinationRequest(body crossSiteRequest, source *protocol.CrossSiteSourceAnswer) protocol.CrossSiteRequest {
	return protocol.CrossSiteRequest{DestinationHostID: body.DestinationHostID, StorageMap: body.StorageMap, NetworkMap: body.NetworkMap, Source: source}
}

// crossSitePreflight implements POST /api/v1/vms/{id}/cross-site/preflight. It stores nothing and
// returns both masters' answers unchanged, so repeating it is always safe.
func (c *Controller) crossSitePreflight(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body crossSiteRequest
	if !decode(w, r, &body) {
		return
	}
	id := r.PathValue("id")
	if !nameValid(id) || !nameValid(body.DestinationHostID) || !crossSiteMapsValid(body.StorageMap, body.NetworkMap) {
		fail(w, http.StatusBadRequest, "destination_host_id and well-formed storage_map and network_map are required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	e, status, err := c.crossSiteEnds(tx, id, body.DestinationHostID)
	tx.Rollback()
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	source, ok := c.sourcePreflight(w, r, id, e)
	if !ok {
		return
	}
	answer, ok := c.relayCrossSite(w, r, e.destCluster, e.destMaster, protocol.CrossSiteActionDestinationPreflight, destinationRequest(body, source))
	if !ok {
		return
	}
	if answer.Destination.ClusterID != e.destCluster || answer.Destination.HostID != body.DestinationHostID {
		fail(w, http.StatusBadGateway, "the destination cluster master answered for another host")
		return
	}
	write(w, http.StatusOK, map[string]any{"source": source, "destination": answer.Destination})
}

// crossSiteMigrate implements POST /api/v1/vms/{id}/cross-site/migrate: the source master's
// current answer, the destination master's reservation with its credential (memory only), then one
// durable command to the source master that carries it.
func (c *Controller) crossSiteMigrate(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.scrubCrossSiteTokens()
	var body crossSiteMigrateRequest
	if !decode(w, r, &body) {
		return
	}
	id := r.PathValue("id")
	if !nameValid(id) || !nameValid(body.RequestID) || !nameValid(body.DestinationHostID) || !crossSiteMapsValid(body.StorageMap, body.NetworkMap) {
		fail(w, http.StatusBadRequest, "stable request_id, destination_host_id and well-formed storage_map and network_map are required")
		return
	}
	payload := crossSitePayload{VMID: id, crossSiteMigrateRequest: body}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, protocol.CrossSiteKindMigrate, payload) {
		return
	}
	e, status, err := c.crossSiteEnds(tx, id, body.DestinationHostID)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	tx.Rollback()
	source, ok := c.sourcePreflight(w, r, id, e)
	if !ok {
		return
	}
	if len(source.Blockers) > 0 {
		fail(w, http.StatusConflict, strings.Join(source.Blockers, "; "))
		return
	}
	answer, ok := c.relayCrossSite(w, r, e.destCluster, e.destMaster, protocol.CrossSiteActionAccept, destinationRequest(body.crossSiteRequest, source))
	if !ok {
		return
	}
	accept := answer.Accept
	if accept.DestinationClusterID != e.destCluster || accept.DestinationHostID != body.DestinationHostID {
		fail(w, http.StatusBadGateway, "the destination cluster master reserved another host")
		return
	}
	c.commandCrossSite(w, user, requestCredential(r), payload, e, *accept)
}

// commandCrossSite journals the one durable command. The replay payload is the client request;
// the credential rides only in the command delivered to the source master.
func (c *Controller) commandCrossSite(w http.ResponseWriter, user, credential string, payload crossSitePayload, e crossSiteEnds, accept protocol.CrossSiteAccept) {
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, payload.RequestID, protocol.CrossSiteKindMigrate, payload) {
		return
	}
	now, status, err := c.crossSiteEnds(tx, payload.VMID, payload.DestinationHostID)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	if now != e {
		fail(w, http.StatusConflict, "a cluster master changed while the destination was reserved; start the move again")
		return
	}
	opID := random()
	cmd := protocol.Command{OperationID: opID, Kind: protocol.CrossSiteKindMigrate, Cluster: &protocol.ClusterCommand{
		RequestID:  payload.RequestID,
		Action:     protocol.CrossSiteActionMigrate,
		Membership: protocol.ClusterMembership{MasterHostID: e.vmMaster},
		CrossSite:  &protocol.CrossSiteCommand{VMID: payload.VMID, Accept: &accept},
	}}
	op, err := c.saveResource(tx, user, credential, payload.RequestID, e.vmCluster, e.vmMaster, payload.VMID, protocol.CrossSiteKindMigrate+":"+payload.VMID+":"+opID, cmd, payload)
	if err == nil {
		var stored []byte
		if stored, err = json.Marshal(storedCrossSiteCommand{Command: cmd, TransferExpiresAt: &accept.ExpiresAt}); err == nil {
			_, err = tx.Exec("UPDATE managed_resources SET command=? WHERE operation_id=?", string(stored), opID)
		}
	}
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the cross-site move")
		return
	}
	// Keep the exact credential for safe redelivery until the source master reports an outcome
	// or the credential's delivery window ends; a written response does not prove delivery.
	time.AfterFunc(max(0, time.Until(clusterJoinDeliveryDeadline(op.CreatedAt, &accept.ExpiresAt))), c.scrubCrossSiteTokens)
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

type crossSiteCommandRequest struct {
	SourceClusterID string `json:"source_cluster_id"`
	OperationID     string `json:"operation_id"`
	RequestID       string `json:"request_id"`
}

// crossSiteCancel implements POST /api/v1/vms/{id}/cross-site/cancel.
func (c *Controller) crossSiteCancel(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.crossSiteCommand(w, r, user, protocol.CrossSiteKindCancel, protocol.CrossSiteActionCancel)
}

// crossSiteRemoveSourceCopy implements POST /api/v1/vms/{id}/cross-site/remove-source-copy.
func (c *Controller) crossSiteRemoveSourceCopy(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.crossSiteCommand(w, r, user, protocol.CrossSiteKindCleanup, protocol.CrossSiteActionCleanup)
}

// crossSiteCommand relays a cancel or a source copy removal to the source master, which Core
// reports for the VM even after it has been rehomed to the destination cluster.
func (c *Controller) crossSiteCommand(w http.ResponseWriter, r *http.Request, user, kind, action string) {
	var body crossSiteCommandRequest
	if !decode(w, r, &body) {
		return
	}
	id := r.PathValue("id")
	if !nameValid(id) || !nameValid(body.RequestID) || !nameValid(body.SourceClusterID) || !protocol.ValidSnapshotOperationID(body.OperationID) {
		fail(w, http.StatusBadRequest, "stable request_id, source_cluster_id and selected operation_id required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	payload := crossSiteCommandPayload{VMID: id, RequestID: body.RequestID, SourceClusterID: body.SourceClusterID, OperationID: body.OperationID}
	if c.replayResource(w, tx, body.RequestID, kind, payload) {
		return
	}
	record, master, cluster, err := c.crossSiteRecord(tx, id, body.SourceClusterID, body.OperationID)
	if err != nil {
		fail(w, http.StatusInternalServerError, "cross-site lookup failed")
		return
	}
	if record == nil {
		fail(w, http.StatusConflict, "the selected cross-site move is no longer reported by its source cluster; refresh before trying again")
		return
	}
	// The command also acts on the destination cluster, which only the source's move record names.
	if !c.requireAccessTx(w, tx, user, record.DestinationClusterID, routeRules[r.Pattern].permission) {
		return
	}
	if err = c.managedHost(tx, cluster, master); err != nil {
		fail(w, http.StatusConflict, "the cluster master that ran the move must be online")
		return
	}
	cmd := protocol.Command{OperationID: random(), Kind: kind, Cluster: &protocol.ClusterCommand{
		RequestID:  body.RequestID,
		Action:     action,
		Membership: protocol.ClusterMembership{MasterHostID: master},
		CrossSite:  &protocol.CrossSiteCommand{VMID: id, OperationID: body.OperationID},
	}}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, cluster, master, id, kind+":"+id+":"+cmd.OperationID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the cross-site request")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

// crossSiteRecords reads each cluster master's own outgoing move records, keyed by VM, with the
// cluster and master that reported them. They are the master's observation, shown even after
// the VM's mirror moved to the destination cluster.
func (c *Controller) crossSiteRecords() (map[string][]protocol.ClusterVMCrossSite, error) {
	return c.crossSiteRecordsQ(c.readDB)
}

func (c *Controller) crossSiteRecordsQ(q sqlQuerier) (map[string][]protocol.ClusterVMCrossSite, error) {
	rows, err := q.Query("SELECT p.id,p.master_host_id,h.inventory FROM clusters p JOIN hosts h ON h.id=p.master_host_id AND h.cluster_id=p.id WHERE h.revoked=0 ORDER BY p.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]protocol.ClusterVMCrossSite{}
	for rows.Next() {
		var cluster, master string
		var raw sql.NullString
		if err = rows.Scan(&cluster, &master, &raw); err != nil {
			return nil, err
		}
		if !raw.Valid {
			continue
		}
		inv, err := c.invCache.getOrParse(master, raw.String)
		if err != nil {
			continue
		}
		for _, record := range outgoingCrossSite(inv.Managed) {
			out[record.VMID] = append(out[record.VMID], record)
		}
	}
	return out, rows.Err()
}

func outgoingCrossSite(managed *protocol.ManagedState) []protocol.ClusterVMCrossSite {
	if managed == nil {
		return nil
	}
	var out []protocol.ClusterVMCrossSite
	for _, record := range managed.ClusterVMCrossSite {
		if record.Direction == "outgoing" {
			out = append(out, record)
		}
	}
	return out
}

func (c *Controller) crossSiteRecord(tx *sql.Tx, vm, sourceCluster, operation string) (*protocol.ClusterVMCrossSite, string, string, error) {
	rows, err := tx.Query("SELECT p.id,p.master_host_id,h.inventory FROM clusters p JOIN hosts h ON h.id=p.master_host_id AND h.cluster_id=p.id WHERE h.revoked=0 ORDER BY p.id")
	if err != nil {
		return nil, "", "", err
	}
	defer rows.Close()
	cache := map[string]*protocol.ManagedState{}
	for rows.Next() {
		var cluster, master string
		var raw sql.NullString
		if err = rows.Scan(&cluster, &master, &raw); err != nil {
			return nil, "", "", err
		}
		for _, record := range outgoingCrossSite(masterManaged(cache, cluster, master, raw)) {
			if cluster == sourceCluster && record.VMID == vm && record.OperationID == operation {
				return &record, master, cluster, nil
			}
		}
	}
	return nil, "", "", rows.Err()
}

// crossSiteRequests returns this Controller's newest cross-site request per VM, so a refusal the
// source master reported asynchronously is shown on the VM it was asked for.
func (c *Controller) crossSiteRequests() (map[string]protocol.Operation, error) {
	return c.crossSiteRequestsQ(c.readDB)
}

func (c *Controller) crossSiteRequestsQ(q sqlQuerier) (map[string]protocol.Operation, error) {
	rows, err := q.Query("SELECT r.name,o.id FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind IN (?,?,?) ORDER BY o.rowid", protocol.CrossSiteKindMigrate, protocol.CrossSiteKindCancel, protocol.CrossSiteKindCleanup)
	if err != nil {
		return nil, err
	}
	newest := map[string]string{}
	for rows.Next() {
		var vm, op string
		if err = rows.Scan(&vm, &op); err != nil {
			rows.Close()
			return nil, err
		}
		newest[vm] = op
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	out := map[string]protocol.Operation{}
	for vm, op := range newest {
		if out[vm], err = scanOperation(q.QueryRow("SELECT * FROM operations WHERE id=?", op)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// rehomeCrossSite moves the Controller's mirror of a VM to the destination cluster once both
// masters agree: the destination master reports it owned in its cluster and the source master
// reports its move committed. The vm-create row's cluster, host and command change together,
// because the active resource view joins on both. Core's answers stay authoritative: nothing here
// decides ownership, and the update is idempotent, so a missed report is repeated by the next.
func rehomeCrossSite(tx *sql.Tx, host string, reported *protocol.ManagedState) error {
	rows, err := tx.Query("SELECT p.id,p.master_host_id,h.inventory FROM clusters p JOIN hosts h ON h.id=p.master_host_id AND h.cluster_id=p.id WHERE h.revoked=0 ORDER BY p.id")
	if err != nil {
		return err
	}
	states := map[string]*protocol.ManagedState{}
	cache := map[string]*protocol.ManagedState{}
	for rows.Next() {
		var cluster, master string
		var raw sql.NullString
		if err = rows.Scan(&cluster, &master, &raw); err != nil {
			rows.Close()
			return err
		}
		if master == host {
			states[cluster] = reported
		} else {
			states[cluster] = masterManaged(cache, cluster, master, raw)
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	for _, source := range states {
		for _, record := range outgoingCrossSite(source) {
			dest := states[record.DestinationClusterID]
			if !record.Committed || dest == nil || !dest.ClusterVMOwnersReported {
				continue
			}
			for _, owner := range dest.ClusterVMOwners {
				if owner.VMID == record.VMID && owner.ClusterID == record.DestinationClusterID && !owner.Deleted {
					if err = rehomeCrossSiteVM(tx, record, owner); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func rehomeCrossSiteVM(tx *sql.Tx, record protocol.ClusterVMCrossSite, owner protocol.ClusterVMOwnership) error {
	var raw, cluster string
	err := tx.QueryRow("SELECT r.command,r.cluster_id FROM managed_resources r JOIN hosts h ON h.id=? AND h.cluster_id=? WHERE r.id=? AND r.kind='vm-create'", owner.HostID, owner.ClusterID, owner.VMID).Scan(&raw, &cluster)
	if err == sql.ErrNoRows || err == nil && cluster == owner.ClusterID {
		return nil
	}
	if err != nil {
		return err
	}
	var cmd protocol.Command
	if json.Unmarshal([]byte(raw), &cmd) != nil || cmd.VM == nil {
		return nil
	}
	var storage, network map[string]string
	var moved string
	if err = tx.QueryRow("SELECT command FROM managed_resources WHERE kind=? AND operation_id=?", protocol.CrossSiteKindMigrate, record.OperationID).Scan(&moved); err == nil {
		var stored protocol.Command
		if json.Unmarshal([]byte(moved), &stored) == nil {
			if accept := crossSiteAccept(stored); accept != nil {
				storage, network = accept.StorageMap, accept.NetworkMap
			}
		}
	} else if err != sql.ErrNoRows {
		return err
	}
	cmd.VM.ClusterID, cmd.VM.HostID = owner.ClusterID, owner.HostID
	for i, disk := range cmd.VM.Disks {
		if to, ok := storage[disk.StorageID]; ok {
			cmd.VM.Disks[i].StorageID = to
		}
	}
	for i, nic := range cmd.VM.NICs {
		if to, ok := network[nic.NetworkID]; ok {
			cmd.VM.NICs[i].NetworkID = to
		}
	}
	command, err := json.Marshal(cmd)
	if err != nil {
		return err
	}
	_, err = tx.Exec("UPDATE managed_resources SET cluster_id=?,host_id=?,command=? WHERE id=? AND kind='vm-create'", owner.ClusterID, owner.HostID, string(command), owner.VMID)
	return err
}

// scrubCrossSiteTokens removes the destination's credential from a stored move command once
// the source master reports any outcome, or once its delivery window ends. A move still queued
// when the window ends can no longer be delivered and fails; a dispatched one stays uncertain
// until the source master reports.
func (c *Controller) scrubCrossSiteTokens() {
	rows, err := c.db.Query("SELECT r.operation_id,r.command,o.status,o.created_at FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind=?", protocol.CrossSiteKindMigrate)
	if err != nil {
		return
	}
	scrub, expired := map[string]string{}, []string{}
	for rows.Next() {
		var opID, raw, status, created string
		if rows.Scan(&opID, &raw, &status, &created) != nil {
			break
		}
		var cmd storedCrossSiteCommand
		if json.Unmarshal([]byte(raw), &cmd) != nil || crossSiteAccept(cmd.Command) == nil || crossSiteScrubbed(cmd.Command) {
			continue
		}
		if (status == "queued" || status == "dispatched") && !clusterJoinDeliveryExpired(created, cmd.TransferExpiresAt) {
			continue
		}
		if status == "queued" {
			expired = append(expired, opID)
		}
		accept := *cmd.Cluster.CrossSite.Accept
		accept.Control.Token, accept.Receiver.Token = "", ""
		cmd.Cluster.CrossSite.Accept = &accept
		if b, marshalErr := json.Marshal(cmd); marshalErr == nil {
			scrub[opID] = string(b)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return
	}
	for opID, command := range scrub {
		c.db.Exec("UPDATE managed_resources SET command=? WHERE operation_id=?", command, opID)
	}
	for _, opID := range expired {
		c.db.Exec("UPDATE operations SET status='failed',error=?,updated_at=? WHERE id=? AND status='queued'", crossSiteCredentialExpired, stamp(), opID)
	}
}

// crossSiteCredentialExpired is what an operator is told about a move whose destination
// credential ran out before the source master collected the command.
const crossSiteCredentialExpired = "the destination's transfer credential expired before the source cluster collected the move; start the move again"
