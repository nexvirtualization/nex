// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

func (c *Controller) initManaged() error {
	// Keep enrollment, replay and history while active projections follow Core's
	// accepted membership, including across a master handoff.
	if err := c.initClusterMembershipProjection(); err != nil {
		return err
	}
	_, err := c.db.Exec(`CREATE TABLE IF NOT EXISTS host_capabilities(host_id TEXT PRIMARY KEY REFERENCES hosts(id),capabilities TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS managed_resources(id TEXT PRIMARY KEY,kind TEXT NOT NULL,cluster_id TEXT NOT NULL REFERENCES clusters(id),host_id TEXT NOT NULL REFERENCES hosts(id),name TEXT NOT NULL,request_id TEXT NOT NULL UNIQUE,payload TEXT NOT NULL,command TEXT NOT NULL,operation_id TEXT NOT NULL UNIQUE REFERENCES operations(id));
 DROP VIEW IF EXISTS active_cluster_resources;
 DROP VIEW IF EXISTS active_cluster_hosts;
 CREATE VIEW active_cluster_hosts AS
 SELECT h.* FROM hosts h WHERE NOT EXISTS (
 SELECT 1 FROM clusters p, json_each(p.membership,'$.members') member
 WHERE p.id=h.cluster_id AND json_extract(p.membership,'$.cluster_id')=p.id
 AND json_extract(member.value,'$.host_id')=h.id AND json_extract(member.value,'$.status')='ejected');
 CREATE VIEW active_cluster_resources AS
 SELECT r.* FROM managed_resources r JOIN active_cluster_hosts h ON h.id=r.host_id AND h.cluster_id=r.cluster_id;`)
	if err != nil {
		return err
	}
	return c.initMedia()
}

// managedHost gives one answer for an unknown host and a host of another cluster, so the refusal
// does not disclose hosts outside the selected cluster.
func (c *Controller) managedHost(tx *sql.Tx, cluster, host string) error {
	var actual string
	var revoked bool
	err := tx.QueryRow("SELECT cluster_id,revoked FROM active_cluster_hosts WHERE id=?", host).Scan(&actual, &revoked)
	if err != nil || actual != cluster || !c.hostFresh(host, revoked) {
		return fmt.Errorf("the host must be online and in the selected cluster")
	}
	return nil
}

func (c *Controller) backupHost(tx *sql.Tx, cluster, host string) error {
	if err := c.managedHost(tx, cluster, host); err != nil {
		return err
	}
	var master string
	if err := tx.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", cluster).Scan(&master); err != nil {
		return err
	}
	if master != host {
		return c.managedHost(tx, cluster, master)
	}
	return nil
}

// placementHost only verifies that the target host is managed in the cluster. Resource
// availability and VM admission are Core's decision.
func (c *Controller) placementHost(tx *sql.Tx, cluster, host string) error {
	if err := c.managedHost(tx, cluster, host); err != nil {
		return err
	}
	var master string
	if err := tx.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", cluster).Scan(&master); err != nil {
		return fmt.Errorf("selected cluster not found")
	}
	// Presentation only: a host the master reports as drained is not offered as a placement
	// target, so the operator sees the reason here instead of waiting for it. The Controller
	// decides nothing about maintenance; the master refuses this placement again.
	return c.maintenanceRefusal(tx, cluster, master, host)
}
func (c *Controller) saveResource(tx *sql.Tx, user, credential, requestID, cluster, host, name, id string, cmd protocol.Command, payload any) (protocol.Operation, error) {
	return c.saveResourceStatus(tx, user, credential, requestID, cluster, host, name, id, "queued", cmd, payload)
}
func (c *Controller) saveResourceStatus(tx *sql.Tx, user, credential, requestID, cluster, host, name, id, status string, cmd protocol.Command, payload any) (protocol.Operation, error) {
	now := time.Now().UTC()
	op := protocol.Operation{ID: cmd.OperationID, HostID: host, Kind: cmd.Kind, RequestID: requestID, Status: status, CreatedAt: now, UpdatedAt: now, Actor: user}
	b, err := json.Marshal(payload)
	if err != nil {
		return op, err
	}
	command, err := json.Marshal(cmd)
	if err != nil {
		return op, err
	}
	_, err = tx.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", op.ID, host, op.Kind, requestID, op.Status, "", now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), user)
	if err == nil {
		_, err = tx.Exec("INSERT INTO managed_resources VALUES(?,?,?,?,?,?,?,?,?)", id, cmd.Kind, cluster, host, name, requestID, string(b), string(command), op.ID)
	}
	if err == nil && status == "queued" {
		// Before the caller commits: the woken host's report waits for this transaction's
		// connection (the database has one), so it reads the committed command.
		c.wakes.notify(host)
		c.eventsHub.publishScoped(c.clusterScope(cluster), cluster, "operations", "audit")
	}
	if err == nil {
		// Requests on an existing VM (vm-power, vm-media, vm-update, vm-delete, cluster-migrate, cluster-snapshot-settle) pass
		// the VM ID as name and a per-request row id; audit the VM so its activity can be found by VM ID.
		target := id
		if (strings.HasPrefix(cmd.Kind, "vm-") && cmd.Kind != "vm-create") || (strings.HasPrefix(cmd.Kind, "snapshot-") && !strings.HasPrefix(cmd.Kind, "snapshot-policy-")) || cmd.Kind == "cluster-migrate" || strings.HasPrefix(cmd.Kind, "cluster-migrate-site") || cmd.Kind == "cluster-snapshot-settle" || slices.Contains(protocol.AppsCommandKinds, cmd.Kind) {
			target = name
		}
		err = c.audit(tx, user, credential, cmd.Kind, target)
	}
	return op, err
}
func (c *Controller) replayResource(w http.ResponseWriter, tx *sql.Tx, requestID, kind string, payload any, cluster ...string) bool {
	var raw, command, storedCluster string
	var opID string
	err := tx.QueryRow("SELECT payload,command,operation_id,cluster_id FROM managed_resources WHERE request_id=?", requestID).Scan(&raw, &command, &opID, &storedCluster)
	if err == sql.ErrNoRows {
		var existing int
		if e := tx.QueryRow("SELECT count(*) FROM operations WHERE request_id=?", requestID).Scan(&existing); e != nil {
			fail(w, 500, "operation lookup failed")
			return true
		}
		if existing > 0 {
			fail(w, 409, "request_id already used for another operation")
			return true
		}
		return false
	}
	if err != nil {
		fail(w, 500, "resource lookup failed")
		return true
	}
	b, _ := json.Marshal(payload)
	if request, ok := payload.(registrationRequest); ok && kind == "network-register" && request.Kind == "vlan" {
		var stored registrationRequest
		if json.Unmarshal([]byte(raw), &stored) == nil {
			canonical, _ := json.Marshal(canonicalVLANRequest(stored))
			raw = string(canonical)
		}
		b, _ = json.Marshal(canonicalVLANRequest(request))
	}
	var cmd protocol.Command
	json.Unmarshal([]byte(command), &cmd)
	targetMatches := true
	if len(cluster) > 1 {
		switch {
		case cmd.BondNetworkCancel != nil:
			targetMatches = cmd.BondNetworkCancel.ParentOperationID == cluster[1]
		case cmd.BondNetworkResume != nil:
			targetMatches = cmd.BondNetworkResume.ParentOperationID == cluster[1]
		case cmd.Bond != nil:
			targetMatches = cmd.Bond.Bond.ID == cluster[1]
		case cmd.BackupPolicy != nil:
			targetMatches = cmd.BackupPolicy.ID == cluster[1]
		case cmd.PolicyDelete != nil:
			targetMatches = cmd.PolicyDelete.PolicyID == cluster[1]
		case cmd.SnapshotPolicy != nil:
			targetMatches = cmd.SnapshotPolicy.ID == cluster[1]
		case cmd.DeleteSnapPolicy != nil:
			targetMatches = cmd.DeleteSnapPolicy.PolicyID == cluster[1]
		case cmd.BackupRepository != nil:
			targetMatches = cmd.BackupRepository.ID == cluster[1]
		case cmd.VM != nil:
			targetMatches = cmd.VM.ID == cluster[1]
		case cmd.ReleaseRetained != nil:
			targetMatches = cmd.ReleaseRetained.VMID == cluster[1]
		case cmd.DiskDetach != nil:
			targetMatches = cmd.DiskDetach.VMID == cluster[1]
		case cmd.DiskAttach != nil:
			targetMatches = cmd.DiskAttach.VMID == cluster[1]
		case cmd.ForgetRepository != nil:
			targetMatches = cmd.ForgetRepository.RepositoryID == cluster[1]
		case cmd.BackupRefresh != nil:
			targetMatches = cmd.BackupRefresh.RepositoryID == cluster[1]
		case cmd.OrphanCleanup != nil:
			targetMatches = cmd.OrphanCleanup.RepositoryID == cluster[1]
		case cmd.ResourceLifecycle != nil:
			targetMatches = (cmd.ResourceLifecycle.HostUplink != nil && cmd.ResourceLifecycle.HostUplink.HostID == cluster[1]) || (cmd.ResourceLifecycle.PrivateBinding != nil && cmd.ResourceLifecycle.PrivateBinding.HostID == cluster[1])
		default:
			targetMatches = false
		}
	}
	if raw != string(b) || cmd.Kind != kind || (len(cluster) > 0 && storedCluster != cluster[0]) || !targetMatches {
		fail(w, 409, "request_id already used for a different request")
		return true
	}
	op, err := scanOperation(tx.QueryRow("SELECT * FROM operations WHERE id=?", opID))
	if err != nil {
		fail(w, 500, "operation lookup failed")
		return true
	}
	write(w, 200, resourceResponse(cmd, op))
	return true
}
func resourceResponse(cmd protocol.Command, op protocol.Operation) any {
	switch {
	case cmd.BondNetwork != nil || cmd.BondNetworkResume != nil:
		return map[string]any{"operation": op}
	case cmd.Bond != nil:
		return map[string]any{"bond": cmd.Bond.Bond, "operation": op}
	case cmd.ClusterRename != nil || cmd.ClusterTagColour != nil || cmd.ClusterHA != nil || cmd.ClusterHAApproval != nil || cmd.Apps != nil:
		return op
	case cmd.Storage != nil:
		v := *cmd.Storage
		v.CredentialReceipt, v.CredentialRequestID = "", ""
		v.Status = op.Status
		v.Error = op.Error
		return v
	case cmd.Network != nil:
		v := *cmd.Network
		v.Status = op.Status
		v.Error = op.Error
		return v
	case cmd.Media != nil:
		v := *cmd.Media
		v.URL = ""
		v.Status = op.Status
		v.Error = op.Error
		return v
	case cmd.Power != nil:
		return map[string]any{"vm_id": cmd.Power.VMID, "action": cmd.Power.Action, "operation": op}
	case cmd.Delete != nil:
		return map[string]any{"vm_id": cmd.Delete.VMID, "delete_disks": cmd.Delete.DeleteDisks, "operation": op}
	case cmd.ReleaseRetained != nil:
		return map[string]any{"vm_id": cmd.ReleaseRetained.VMID, "operation": op}
	case cmd.DiskDetach != nil:
		return map[string]any{"vm_id": cmd.DiskDetach.VMID, "detached_id": cmd.DiskDetach.DetachedID, "operation": op}
	case cmd.DiskAttach != nil:
		return map[string]any{"vm_id": cmd.DiskAttach.VMID, "operation": op}
	case cmd.VMMedia != nil:
		return map[string]any{"vm_id": cmd.VMMedia.VMID, "action": cmd.VMMedia.Action, "media_id": cmd.VMMedia.MediaID, "operation": op}
	case cmd.StorageLifecycle != nil:
		return map[string]any{"repository_id": cmd.StorageLifecycle.RepositoryID, "action": cmd.StorageLifecycle.Action, "operation": op}
	case cmd.ResourceLifecycle != nil:
		return map[string]any{"resource": cmd.ResourceLifecycle.Resource, "resource_id": cmd.ResourceLifecycle.ResourceID, "action": cmd.ResourceLifecycle.Action, "operation": op}
	case cmd.CredentialRetire != nil:
		return map[string]any{"receipt": cmd.CredentialRetire.Receipt, "action": "retire", "operation": op}
	case cmd.ControllerHandover != nil:
		// Never the tokens: only who the master was asked to bring across.
		return map[string]any{"cluster_id": cmd.ControllerHandover.ClusterID, "host_ids": handoverMemberIDs(cmd.ControllerHandover), "operation": op}
	case cmd.Cluster != nil:
		if cmd.Cluster.Action == "maintenance" {
			return map[string]any{"host_id": cmd.Cluster.MemberHostID, "enabled": cmd.Cluster.Enabled, "operation": op}
		}
		if cmd.Cluster.Action == "evacuate" && cmd.Cluster.Evacuation != nil {
			return map[string]any{"host_id": cmd.Cluster.MemberHostID, "action": cmd.Cluster.Evacuation.Action, "operation": op}
		}
		if cmd.Cluster.Action == "host-power" && cmd.Cluster.Power != nil {
			return map[string]any{"host_id": cmd.Cluster.MemberHostID, "action": cmd.Cluster.Power.Action, "operation": op}
		}
		// A master change, an eject and a cancel answer with the subject host and the
		// action that was asked for; the transfer's stage is reported by the hosts.
		// A promotion answers with the candidate it was addressed to.
		if strings.HasPrefix(cmd.Kind, "cluster-migrate-site") && cmd.Cluster.CrossSite != nil {
			response := map[string]any{"vm_id": cmd.Cluster.CrossSite.VMID, "operation": op}
			if accept := cmd.Cluster.CrossSite.Accept; accept != nil {
				response["destination_host_id"] = accept.DestinationHostID
			}
			return response
		}
		if cmd.Cluster.IsVMMigration() && cmd.Cluster.Migrate != nil {
			return map[string]any{"vm_id": cmd.Cluster.Migrate.VMID, "target_host_id": cmd.Cluster.Migrate.TargetHostID, "operation": op}
		}
		if cmd.Cluster.Action == "snapshot-settle" && cmd.Cluster.SnapshotSettle != nil {
			return map[string]any{"vm_id": cmd.Cluster.SnapshotSettle.VMID, "outcome": cmd.Cluster.SnapshotSettle.Outcome, "operation": op}
		}
		if cmd.Cluster.Action == "master-change" || cmd.Cluster.Action == "eject" || cmd.Cluster.Action == "transfer-cancel" || cmd.Cluster.Action == "promote" {
			return map[string]any{"host_id": cmd.Cluster.MemberHostID, "action": cmd.Cluster.Action, "operation": op}
		}
		// A cluster update answers with the durable operation only.
		if cmd.Cluster.Update != nil {
			return map[string]any{"operation": op}
		}
		if cmd.Cluster.Action == protocol.ClusterCommandRecover || cmd.Cluster.Action == protocol.ClusterCommandRecoverCancel {
			return map[string]any{"action": cmd.Cluster.Action, "operation": op}
		}
		// Never the invitation, the cluster CA or the master URL: a join response carries only
		// who was asked to join and the durable operation that asked.
		return map[string]any{"host_id": cmd.Cluster.MemberHostID, "peer_origin": cmd.Cluster.PeerOrigin, "operation": op}
	case cmd.ManagementNetwork != nil:
		return map[string]any{"host_id": cmd.ManagementNetwork.HostID, "action": cmd.ManagementNetwork.Action, "operation": op}
	case cmd.ImageUpdate != nil:
		return map[string]any{"host_id": cmd.ImageUpdate.HostID, "action": cmd.ImageUpdate.Action, "operation": op}
	case cmd.SystemDiskReplace != nil:
		return map[string]any{"host_id": cmd.SystemDiskReplace.HostID, "operation": op}
	case cmd.ZFSReplace != nil:
		return map[string]any{"repository_id": cmd.ZFSReplace.RepositoryID, "host_id": cmd.ZFSReplace.HostID, "old_device": cmd.ZFSReplace.OldDevice, "operation": op}
	case cmd.ZFSProvision != nil:
		response := map[string]any{"name": cmd.ZFSProvision.Name, "cluster_id": cmd.ZFSProvision.ClusterID, "scope": cmd.ZFSProvision.Scope, "hosts": cmd.ZFSProvision.Hosts, "operation": op}
		if cmd.ZFSProvision.RepositoryID != "" {
			response["repository_id"] = cmd.ZFSProvision.RepositoryID
		}
		return response
	case cmd.BackupRepository != nil:
		return map[string]any{"repository_id": cmd.BackupRepository.ID, "name": cmd.BackupRepository.Name, "operation": op}
	case cmd.PolicyDelete != nil:
		return map[string]any{"policy_id": cmd.PolicyDelete.PolicyID, "operation": op}
	case cmd.BackupPolicy != nil:
		out := map[string]any{"policy_id": cmd.BackupPolicy.ID, "operation": op}
		if cmd.VM != nil {
			out["vm_id"] = cmd.VM.ID
		}
		return out
	case cmd.DeleteSnapPolicy != nil:
		return map[string]any{"policy_id": cmd.DeleteSnapPolicy.PolicyID, "operation": op}
	case cmd.SnapshotPolicy != nil:
		return map[string]any{"policy_id": cmd.SnapshotPolicy.ID, "operation": op}
	case cmd.Backup != nil && cmd.VM != nil:
		return map[string]any{"vm_id": cmd.VM.ID, "repository_id": cmd.Backup.RepositoryID, "operation": op}
	case cmd.Restore != nil:
		return map[string]any{
			"repository_id": cmd.Restore.RepositoryID, "recovery_point_id": cmd.Restore.RecoveryPointID,
			"new_vm_id": cmd.Restore.NewVMID, "new_vm_name": cmd.Restore.NewVMName,
			"storage_id": cmd.Restore.StorageID, "operation": op,
		}
	case cmd.RestoreReplace != nil:
		return map[string]any{
			"repository_id": cmd.RestoreReplace.RepositoryID, "recovery_point_id": cmd.RestoreReplace.RecoveryPointID,
			"original_vm_id": cmd.RestoreReplace.OriginalVMID, "storage_id": cmd.RestoreReplace.StorageID,
			"operation": op,
		}
	case cmd.Snapshot != nil && cmd.Snapshot.Clone != nil && cmd.VM != nil:
		return map[string]any{
			"vm_id": cmd.VM.ID, "snapshot_id": cmd.Snapshot.SnapshotID,
			"new_vm_id": cmd.Snapshot.Clone.NewVMID, "new_vm_name": cmd.Snapshot.Clone.NewVMName,
			"storage_id": cmd.Snapshot.Clone.StorageID, "operation": op,
		}
	default:
		if cmd.VM == nil {
			return map[string]any{"operation": op}
		}
		return map[string]any{"vm_id": cmd.VM.ID, "operation": op}
	}
}

// registrationApplied checks the command status updated by host reports.
// The operation status records the original outcome and can still indicate failure.
func registrationApplied(raw string) bool {
	var cmd protocol.Command
	if json.Unmarshal([]byte(raw), &cmd) != nil {
		return true // Unreadable: never treat it as a discardable request record.
	}
	switch {
	case cmd.Network != nil:
		return cmd.Network.Status == "succeeded"
	case cmd.Storage != nil:
		return cmd.Storage.Status == "succeeded"
	}
	return true
}

// discardFailedRegistration handles a bodyless delete locally only if the operation
// failed and no host reports the resource as applied. Only the request row is local
// to this Controller. Keep the operation and audit history, and relay nothing.
// Other registrations follow the caller's normal removal path.
func (c *Controller) discardFailedRegistration(w http.ResponseWriter, user, credential, id string) bool {
	const kind = "network-register"
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return true
	}
	defer tx.Rollback()
	var status, raw string
	if tx.QueryRow("SELECT o.status,r.command FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id=? AND r.kind=?", id, kind).Scan(&status, &raw) != nil || status != "failed" {
		return false
	}
	var command protocol.Command
	if json.Unmarshal([]byte(raw), &command) != nil || command.Network != nil && command.Network.Kind == "private" {
		return false
	}
	if registrationApplied(raw) {
		fail(w, http.StatusConflict, "a host is already using this registration, so it cannot be discarded; remove it instead")
		return true
	}
	if _, err = tx.Exec("DELETE FROM managed_resources WHERE id=? AND kind=?", id, kind); err != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not discard the failed registration")
		return true
	}
	if c.audit(tx, user, credential, strings.TrimSuffix(kind, "-register")+".discard", id) != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not discard the failed registration")
		return true
	}
	write(w, http.StatusOK, map[string]any{"id": id, "deleted": true})
	return true
}

// failedVMCreateRecordID is an internal primary key for a failed create's retained replay
// record. Valid guest IDs cannot contain a colon, so this cannot be a guest identity.
func failedVMCreateRecordID(operationID string) string { return "failed-vm-create:" + operationID }

func moveFailedVMCreateRecord(tx *sql.Tx, id string) error {
	_, err := tx.Exec("UPDATE managed_resources SET id='failed-vm-create:' || operation_id WHERE id=? AND kind='vm-create' AND operation_id IN (SELECT id FROM operations WHERE status='failed')", id)
	return err
}
func (c *Controller) listResources(w http.ResponseWriter, kind string) {
	out, err := c.readResources(kind)
	if err != nil {
		fail(w, 500, "resource lookup failed")
		return
	}
	write(w, 200, out)
}

func (c *Controller) readResources(kind string) ([]any, error) {
	return c.readResourcesQ(c.readDB, kind)
}

func (c *Controller) readResourcesQ(q sqlQuerier, kind string) ([]any, error) {
	rows, err := q.Query("SELECT r.id,r.command,o.id,o.host_id,o.kind,o.request_id,o.status,o.error,o.created_at,o.updated_at,o.actor FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind=? ORDER BY r.name,r.id", kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []any{}
	for rows.Next() {
		var rowID, raw, created, updated string
		var op protocol.Operation
		if err := rows.Scan(&rowID, &raw, &op.ID, &op.HostID, &op.Kind, &op.RequestID, &op.Status, &op.Error, &created, &updated, &op.Actor); err != nil {
			return nil, err
		}
		var cmd protocol.Command
		if err := json.Unmarshal([]byte(raw), &cmd); err != nil {
			return nil, err
		}
		// A storage request is listed only until it settles. Then it is this Controller's replay
		// record: its outcome stays in the operation history, and an applied repository is listed
		// from Core's report under the ID Core gave it.
		if strings.HasPrefix(rowID, "pending-storage-") && (op.Status == "succeeded" || op.Status == "failed") {
			continue
		}
		out = append(out, resourceResponse(cmd, op))
	}
	return out, rows.Err()
}

type registrationRequest struct {
	Bond      *protocol.Bond           `json:"bond,omitempty"`
	RequestID string                   `json:"request_id"`
	ClusterID string                   `json:"cluster_id"`
	HostID    string                   `json:"host_id"`
	Name      string                   `json:"name"`
	Path      string                   `json:"path,omitempty"`
	Kind      string                   `json:"kind,omitempty"`
	Source    string                   `json:"source,omitempty"`
	Uplink    string                   `json:"uplink,omitempty"`
	VLAN      int                      `json:"vlan,omitempty"`
	MTU       int                      `json:"mtu,omitempty"`
	Private   *protocol.PrivateNetwork `json:"private,omitempty"`
	// HostUplinks is a new cluster VLAN's NIC on each member host; the master's own is Uplink.
	HostUplinks []protocol.HostUplink `json:"host_uplinks,omitempty"`
	// Bridges is a shared network's whole host list, the master included.
	Bridges []protocol.HostBridge `json:"bridges,omitempty"`
}

var networkSource = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
var identifierValid = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`).MatchString
var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString

func storagePathValid(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" && len(path) <= 4096 && !strings.ContainsAny(path, "\x00\r\n")
}

// networkShapeValid accepts an applied registration: a VLAN with its derived bridge, or a
// bridge/libvirt network source with an optional uplink on bridges only.
func networkShapeValid(kind, source, uplink string, vlan int) bool {
	if kind == "vlan" {
		return protocol.ValidateVLAN(protocol.NetworkRegistration{Kind: "vlan", Uplink: uplink, VLAN: vlan, Source: source}) == nil
	}
	return (kind == "bridge" || kind == "network") && networkSource.MatchString(source) && vlan == 0 && (uplink == "" || (kind == "bridge" && protocol.ValidUplink(uplink)))
}

func networkRegistrationValid(n protocol.NetworkRegistration) bool {
	if n.Kind == "private" {
		return n.Private != nil && n.Uplink == "" && n.VLAN == 0 && n.MTU == 0 && len(n.HostUplinks) == 0 && networkSource.MatchString(n.Source) && protocol.ValidatePrivateNetwork(*n.Private) == nil
	}
	if n.Kind == "vlan" {
		return n.Private == nil && protocol.ValidateVLAN(n) == nil
	}
	if n.Kind == "shared" {
		return protocol.ValidateSharedNetwork(n) == nil
	}
	return n.Private == nil && n.MTU == 0 && networkShapeValid(n.Kind, n.Source, n.Uplink, n.VLAN)
}

// networkKey names the host resource a registration claims; VLAN and plain bridge
// registrations share the bridge namespace. A shared network claims only its own ID: its bridge
// may also carry the host's own network, and its source is empty on a host it leaves out.
func networkKey(id, kind, source string) string {
	switch kind {
	case "network":
		return "network:" + source
	case "shared":
		return "shared:" + id
	}
	return "bridge:" + source
}

func canonicalVLANRequest(v registrationRequest) registrationRequest {
	if v.Kind == "vlan" {
		v.Name = strings.TrimSpace(v.Name)
		v.Source = protocol.GuestBridge(v.Uplink, v.VLAN)
		// Registration forces member uplinks to manual; copy so that never rewrites the caller's slice.
		v.HostUplinks = slices.Clone(v.HostUplinks)
		for i := range v.HostUplinks {
			v.HostUplinks[i].Method = "manual"
		}
	}
	return v
}

func (c *Controller) storage(w http.ResponseWriter, r *http.Request, user, csrf string) {
	if r.Method == "GET" {
		c.listResources(w, "storage-register")
		return
	}
	c.registerStorage(w, r, user)
}
func (c *Controller) networks(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.registerResource(w, r, user, "network-register")
}
func (c *Controller) registerResource(w http.ResponseWriter, r *http.Request, user, kind string) {
	if r.Method == "GET" {
		c.listResources(w, kind)
		return
	}
	var v registrationRequest
	if !decode(w, r, &v) {
		return
	}
	received := canonicalVLANRequest(v)
	if v.Private != nil {
		settings := *v.Private
		v.Private = &settings
	}
	if !nameValid(v.Name) || !nameValid(v.RequestID) || !nameValid(v.HostID) || !nameValid(v.ClusterID) {
		fail(w, 400, "name, cluster_id, host_id and stable request_id required")
		return
	}
	if v.Bridges != nil && v.Kind != "shared" {
		fail(w, 400, "host bridges apply only to a shared network")
		return
	}
	if v.Bond != nil {
		if kind != "network-register" {
			fail(w, http.StatusBadRequest, "inline bonds apply only to network creation")
			return
		}
		c.registerBondNetwork(w, user, requestCredential(r), v)
		return
	}
	v.Name = strings.TrimSpace(v.Name)
	if len(v.HostUplinks) > 0 && (kind != "network-register" || v.Kind != "vlan") {
		fail(w, 400, "host uplinks apply only to a cluster VLAN network")
		return
	}
	if v.Private != nil && (kind != "network-register" || v.Kind != "private") {
		fail(w, 400, "private settings apply only to a private network")
		return
	}
	if kind == "storage-register" {
		if !storagePathValid(v.Path) || v.Kind != "" || v.Source != "" || v.Uplink != "" || v.VLAN != 0 || v.MTU != 0 {
			fail(w, 400, "clean absolute existing storage path required")
			return
		}
	} else if v.Kind == "private" {
		if v.Private == nil || v.Private.VNI != 0 || v.Path != "" || v.Source != "" || v.Uplink != "" || v.VLAN != 0 || v.MTU != 0 {
			fail(w, 400, "private networks take explicit host transports and MTU; Core allocates the VNI and devices")
			return
		}
		if v.Private.MTU == 0 {
			v.Private.MTU = 1450
		}
		allocated := *v.Private
		allocated.VNI = 1
		if err := protocol.ValidatePrivateNetwork(allocated); err != nil {
			fail(w, 400, err.Error())
			return
		}
	} else if v.Kind == "vlan" {
		// The bridge name is derived, so identical requests replay identically.
		if v.Path != "" || v.Source != "" {
			fail(w, 400, "VLAN networks take an uplink NIC and VLAN ID; the bridge name is derived")
			return
		}
		v.Source = protocol.GuestBridge(v.Uplink, v.VLAN)
		if err := protocol.ValidateVLAN(protocol.NetworkRegistration{Kind: "vlan", Uplink: v.Uplink, VLAN: v.VLAN, MTU: v.MTU, Source: v.Source}); err != nil {
			fail(w, 400, err.Error())
			return
		}
	} else if v.Kind == "shared" {
		if v.Path != "" || v.Source != "" {
			fail(w, 400, "a shared network carries only a name and its host bridges")
			return
		}
		if err := protocol.ValidateSharedNetwork(protocol.NetworkRegistration{Kind: v.Kind, Uplink: v.Uplink, VLAN: v.VLAN, MTU: v.MTU, Bridges: v.Bridges}); err != nil {
			fail(w, 400, err.Error())
			return
		}
	} else if v.Path != "" || v.Uplink != "" || v.VLAN != 0 || v.MTU != 0 || (v.Kind != "bridge" && v.Kind != "network") || !networkSource.MatchString(v.Source) {
		fail(w, 400, "existing bridge or libvirt network source required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	// Keep the requested host for replay, before rehoming a cluster network onto its master.
	if c.replayResource(w, tx, v.RequestID, kind, received) {
		return
	}
	if err = c.managedHost(tx, v.ClusterID, v.HostID); err != nil {
		fail(w, 409, err.Error())
		return
	}
	clusterWide := protocol.IsClusterSharedNetwork(protocol.NetworkRegistration{Kind: v.Kind})
	if clusterWide {
		var master string
		if err = tx.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", v.ClusterID).Scan(&master); err != nil || master == "" {
			fail(w, 409, "cluster master is unavailable")
			return
		}
		// Cluster networks are master-owned desired state. Members pull and materialize them.
		v.HostID = master
		inv, err := hostInventory(tx, v.HostID)
		if err != nil {
			fail(w, 500, "inventory unavailable")
			return
		}
		if v.Kind == "vlan" {
			if err = uplinkObserved(inv, v.Uplink); err != nil {
				fail(w, 409, err.Error())
				return
			}
			for i, row := range v.HostUplinks {
				v.HostUplinks[i].Method = "manual"
				if row.HostID == master || row.Uplink == "" || protocol.ValidateHostUplink(v.HostUplinks[i]) != nil {
					fail(w, 400, "each member host uplink needs a NIC name of at most 10 characters")
					return
				}
				if err = c.managedHost(tx, v.ClusterID, row.HostID); err != nil {
					fail(w, 409, err.Error())
					return
				}
				memberInv, invErr := hostInventory(tx, row.HostID)
				if invErr != nil {
					fail(w, 500, "inventory unavailable")
					return
				}
				if err = uplinkObserved(memberInv, row.Uplink); err != nil {
					fail(w, 409, err.Error())
					return
				}
			}
		} else if v.Kind == "shared" {
			if err = c.managedHost(tx, v.ClusterID, master); err != nil {
				fail(w, 409, "the cluster master must be online")
				return
			}
			if err = c.sharedBridgesUsable(tx, v.ClusterID, "", v.Bridges); err != nil {
				fail(w, 409, err.Error())
				return
			}
			v.Source = protocol.LocalBridge(protocol.NetworkRegistration{Bridges: v.Bridges}, master)
		} else if err = c.privateNetworkHostsManaged(tx, v.ClusterID, master, v.Private.Bindings); err != nil {
			fail(w, 409, err.Error())
			return
		}
	}
	id, opID := random(), random()
	cmd := protocol.Command{OperationID: opID, Kind: kind}
	if kind == "storage-register" {
		cmd.Storage = &protocol.StorageRegistration{ID: id, ClusterID: v.ClusterID, HostID: v.HostID, Name: v.Name, Path: v.Path, OperationID: opID, Status: "queued"}
	} else {
		cmd.Network = &protocol.NetworkRegistration{ID: id, ClusterID: v.ClusterID, HostID: v.HostID, Name: v.Name, Kind: v.Kind, Source: v.Source, Uplink: v.Uplink, VLAN: v.VLAN, MTU: v.MTU, Private: v.Private, HostUplinks: v.HostUplinks, Bridges: v.Bridges, OperationID: opID, Status: "queued"}
		if clusterWide {
			cmd.Network.Generation = 1
		}
	}
	op, err := c.saveResource(tx, user, requestCredential(r), v.RequestID, v.ClusterID, v.HostID, v.Name, id, cmd, received)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the registration")
		return
	}
	write(w, 201, resourceResponse(cmd, op))
}

// hostSupportsCapability reports whether the host's last report advertised a capability.
func hostSupportsCapability(tx *sql.Tx, host, capability string) bool {
	var raw string
	var caps []string
	return tx.QueryRow("SELECT capabilities FROM host_capabilities WHERE host_id=?", host).Scan(&raw) == nil && json.Unmarshal([]byte(raw), &caps) == nil && slices.Contains(caps, capability)
}

type resourceLifecycleAPIRequest struct {
	PrivateBinding     *protocol.PrivateBinding `json:"private_binding,omitempty"`
	RequestID          string                   `json:"request_id"`
	ClusterID          string                   `json:"cluster_id"`
	ExpectedGeneration uint64                   `json:"expected_generation,omitempty"`
	Name               string                   `json:"name,omitempty"`
	MTU                *int                     `json:"mtu,omitempty"`
	// Uplink is the member's new NIC or bond; map only, empty clears the row.
	Uplink string `json:"uplink,omitempty"`
	// Bridges replaces a shared network's whole host list; absent leaves it alone.
	Bridges []protocol.HostBridge `json:"bridges,omitempty"`
}

func (c *Controller) removeNetwork(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.networkLifecycle(w, r, user, "remove")
}
func (c *Controller) renameNetwork(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.networkLifecycle(w, r, user, "update")
}
func (c *Controller) mapNetworkHostUplink(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.networkLifecycle(w, r, user, "map")
}

func (c *Controller) mapNetworkHostTransport(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.networkLifecycle(w, r, user, "map-private")
}

// networkLifecycle relays a cluster network's removal, edit or member uplink map to the cluster
// master's Core, which does the work, journals the tombstone or the new generation, and
// propagates it to members. The Controller keeps nothing: the mirror row changes only when
// the master reports it, and a fresh Controller rebuilds the same picture from that report.
func (c *Controller) networkLifecycle(w http.ResponseWriter, r *http.Request, user, action string) {
	privateMap := action == "map-private"
	if privateMap {
		action = "map"
	}
	id := r.PathValue("id")
	// A registration the master refused published nothing on any host, so discarding it is
	// local and takes no body. Answered before the removal body is even read, exactly as
	// deleteMedia answers a failed import.
	if action == "remove" && identifierValid(id) && c.discardFailedRegistration(w, user, requestCredential(r), id) {
		return
	}
	var body resourceLifecycleAPIRequest
	if !decode(w, r, &body) {
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if !identifierValid(id) || !nameValid(body.RequestID) || !nameValid(body.ClusterID) {
		fail(w, http.StatusBadRequest, "network, cluster_id and stable request_id required")
		return
	}
	// Checked before the replay: a stored body cannot tell an empty list from an absent one.
	if body.Bridges != nil {
		if err := protocol.ValidateHostBridges(body.Bridges); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	// A manual row is the operator's choice; an empty uplink clears the row so the member
	// detects its uplink again.
	var mapped *protocol.HostUplink
	var transport *protocol.PrivateBinding
	if privateMap {
		if body.PrivateBinding == nil || body.Uplink != "" {
			fail(w, http.StatusBadRequest, "a private map carries only an explicit transport binding")
			return
		}
		binding := *body.PrivateBinding
		if binding.HostID != "" && binding.HostID != r.PathValue("host_id") {
			fail(w, http.StatusBadRequest, "private transport host does not match the target")
			return
		}
		binding.HostID = r.PathValue("host_id")
		if err := protocol.ValidatePrivateBinding(binding); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		transport = &binding
	} else if body.PrivateBinding != nil {
		fail(w, http.StatusBadRequest, "private transport bindings require the host-transports operation")
		return
	} else if action == "map" {
		mapped = &protocol.HostUplink{HostID: r.PathValue("host_id"), Uplink: body.Uplink}
		if mapped.Uplink != "" {
			mapped.Method = "manual"
		}
		if !nameValid(mapped.HostID) || protocol.ValidateHostUplink(*mapped) != nil {
			fail(w, http.StatusBadRequest, "host and an uplink NIC name of at most 10 characters required")
			return
		}
	} else if body.Uplink != "" {
		fail(w, http.StatusBadRequest, "only an uplink map carries an uplink")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	// The payload is stored exactly as received, so an identical retry replays and a
	// different body under the same request_id is refused.
	replayTarget := []string{body.ClusterID}
	if mapped != nil {
		replayTarget = append(replayTarget, mapped.HostID)
	} else if transport != nil {
		replayTarget = append(replayTarget, transport.HostID)
	}
	if c.replayResource(w, tx, body.RequestID, "network-"+action, body, replayTarget...) {
		return
	}
	// The cluster master owns cluster networks; a client-named host is never trusted.
	var master string
	if err = tx.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", body.ClusterID).Scan(&master); err != nil || master == "" {
		fail(w, http.StatusConflict, "cluster master is unavailable")
		return
	}
	if err = c.managedHost(tx, body.ClusterID, master); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	var raw, status string
	if err = tx.QueryRow("SELECT r.command,o.status FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id=? AND r.kind='network-register' AND r.cluster_id=? AND r.host_id=?", id, body.ClusterID, master).Scan(&raw, &status); err != nil {
		fail(w, http.StatusNotFound, "network is not registered on this cluster's master")
		return
	}
	var registered protocol.Command
	if json.Unmarshal([]byte(raw), &registered) != nil || registered.Network == nil {
		fail(w, http.StatusNotFound, "network is not registered on this cluster's master")
		return
	}
	if status != "succeeded" && !(action == "remove" && registered.Network.Kind == "private" && (status == "needs_attention" || status == "failed")) {
		fail(w, http.StatusNotFound, "network is not registered on this cluster's master")
		return
	}
	if !protocol.IsClusterSharedNetwork(*registered.Network) {
		fail(w, http.StatusConflict, "only Core-managed cluster networks support this operation")
		return
	}
	if action == "map" && registered.Network.Kind == "shared" {
		fail(w, http.StatusBadRequest, "a shared network has no uplinks or transports; edit the network to change its bridges")
		return
	}
	if body.Bridges != nil && registered.Network.Kind != "shared" {
		fail(w, http.StatusBadRequest, "host bridges apply only to a shared network")
		return
	}
	if (transport != nil && registered.Network.Kind != "private") || (mapped != nil && registered.Network.Kind == "private") {
		fail(w, http.StatusBadRequest, "private networks use typed transport mappings; VLAN networks use uplink mappings")
		return
	}
	if action == "update" && registered.Network.Kind != "vlan" && body.MTU != nil {
		fail(w, http.StatusBadRequest, "MTU updates apply only to cluster VLAN networks")
		return
	}
	if transport != nil {
		if err := c.privateNetworkHostsManaged(tx, body.ClusterID, master, []protocol.PrivateBinding{*transport}); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
	}
	if protocol.NetworkGeneration(*registered.Network) != body.ExpectedGeneration {
		fail(w, http.StatusConflict, "the network changed since it was loaded; refresh and try again")
		return
	}
	// Only what the operator changed is checked, so a host that is down does not block editing the rest.
	changed := slices.DeleteFunc(slices.Clone(body.Bridges), func(row protocol.HostBridge) bool {
		return protocol.LocalBridge(*registered.Network, row.HostID) == row.Bridge
	})
	if err = c.sharedBridgesUsable(tx, body.ClusterID, id, changed); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if mapped != nil {
		var hostCluster string
		if err = tx.QueryRow("SELECT cluster_id FROM active_cluster_hosts WHERE id=?", mapped.HostID).Scan(&hostCluster); err != nil {
			fail(w, http.StatusNotFound, "host not found")
			return
		}
		if hostCluster != body.ClusterID {
			fail(w, http.StatusConflict, "host is not a member of this network's cluster")
			return
		}
		if mapped.HostID == master {
			fail(w, http.StatusConflict, "the cluster master carries this network on its registered uplink; remove and re-add the network to change it")
			return
		}
		if mapped.Uplink != "" {
			inv, err := hostInventory(tx, mapped.HostID)
			if err != nil {
				fail(w, http.StatusInternalServerError, "inventory unavailable")
				return
			}
			if err = uplinkObserved(inv, mapped.Uplink); err != nil {
				fail(w, http.StatusConflict, err.Error())
				return
			}
		}
	}
	v := protocol.ResourceLifecycleRequest{Resource: "network", Action: action, ResourceID: id, ClusterID: body.ClusterID, HostID: master, ExpectedGeneration: body.ExpectedGeneration, Name: body.Name, MTU: body.MTU, HostUplink: mapped, PrivateBinding: transport, Bridges: body.Bridges}
	if err = protocol.ValidateResourceLifecycle(v); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	opID := random()
	cmd := protocol.Command{OperationID: opID, Kind: "network-" + action, ResourceLifecycle: &v}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, body.ClusterID, master, registered.Network.Name, "network-operation-"+opID, cmd, body)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "network operation failed")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

// adoptManaged runs in the report transaction after applying results. A replacement
// Controller recovers applied journal entries from the master with their original
// IDs and names under the current cluster and host. Record success without dispatch
// because registering them again would fail. Existing entries need no update.
//
// Appliance deployments populate appliances. Preserve failed and needs_attention
// outcomes. For invalid, conflicting, unresolved or missing libvirt entries, record
// one needs_attention operation and audit the reason.
func (c *Controller) adoptManaged(tx *sql.Tx, host string, inv *protocol.Inventory, vmDefinitionChanged *bool) error {
	return c.adoptManagedWithSettled(tx, host, inv, nil, vmDefinitionChanged)
}

func (c *Controller) adoptManagedWithSettled(tx *sql.Tx, host string, inv *protocol.Inventory, settledOps map[string]bool, vmDefinitionChanged *bool) error {
	m := inv.Managed
	if m == nil {
		return nil
	}
	var cluster string
	if err := tx.QueryRow("SELECT cluster_id FROM hosts WHERE id=?", host).Scan(&cluster); err != nil {
		return err
	}
	// Only this report may refresh private proofs; omitted or invalid rows keep identity alone.
	if _, err := tx.Exec("UPDATE managed_resources SET command=json_remove(command,'$.network.member_access') WHERE host_id=? AND kind='network-register' AND json_extract(command,'$.network.kind')='private' AND operation_id IN (SELECT id FROM operations WHERE status='succeeded')", host); err != nil {
		return err
	}
	// A storage request still awaiting its repository ID holds no source: Core's report decides.
	taken := map[string]bool{}
	rows, err := tx.Query("SELECT r.id,r.kind,r.name,r.payload FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE (r.host_id=? AND r.kind IN ('storage-register','network-register') AND o.status!='failed' AND r.id NOT LIKE 'pending-storage-%') OR (r.cluster_id=? AND r.kind='vm-create' AND o.status!='failed')", host, cluster)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, kind, name, raw string
		if err = rows.Scan(&id, &kind, &name, &raw); err != nil {
			rows.Close()
			return err
		}
		var old registrationRequest
		json.Unmarshal([]byte(raw), &old)
		switch kind {
		case "storage-register":
			var storageOld storageRegisterRequest
			if json.Unmarshal([]byte(raw), &storageOld) == nil && (storageOld.Kind != "" || storageOld.Path != "") {
				taken[storageRegistrationKey(protocol.StorageRegistration{Path: storageOld.Path, Kind: storageOld.Kind, Source: storageOld.Source})] = true
			} else {
				taken["path:"+old.Path] = true
			}
		case "network-register":
			old = canonicalVLANRequest(old)
			taken[networkKey(id, old.Kind, old.Source)] = true
		default:
			taken["vm:"+name] = true
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	// Core clears operation fields from its steady-state repository projection. The matching
	// successful journal outcome carries the Controller operation ID and Core-allocated ID. An
	// imported repository keeps its recorded ID, so an earlier registration of the same ID has a
	// succeeded outcome too: only the one whose request still awaits its ID is the match.
	storageOperation := map[string]string{}
	for _, outcome := range m.Outcomes {
		if outcome.Kind == "storage-register" && outcome.Status == "succeeded" && identifierValid(outcome.ID) && identifierValid(outcome.OperationID) {
			var pending int
			if err = tx.QueryRow("SELECT count(*) FROM managed_resources WHERE id=?", "pending-storage-"+outcome.OperationID).Scan(&pending); err != nil {
				return err
			}
			if pending > 0 {
				storageOperation[outcome.ID] = outcome.OperationID
			}
		}
	}
	// A Core-provisioned ZFS repository has one canonical master projection even
	// when its scope selects only a member. If the master no longer reports that
	// registration, its durable Core record did not complete or was removed; do
	// not keep a successful Controller mirror from an earlier report.
	if err = c.reconcileZFSStorageProjections(tx, cluster, host, m.Storage, inv.Checks); err != nil {
		return err
	}
	count := func(query string, args ...any) (int, error) {
		var n int
		err := tx.QueryRow(query, args...).Scan(&n)
		return n, err
	}
	// held reports an entry this Controller already knows under the same ID and kind: the
	// steady state of every report after adoption, which needs no record.
	held := func(id, kind string) (bool, error) {
		n, err := count("SELECT count(*) FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id=? AND r.kind=? AND o.status!='failed'", id, kind)
		return n > 0, err
	}
	free := func(id, key string) (bool, error) {
		if !identifierValid(id) || taken[key] {
			return false, nil
		}
		n, err := count("SELECT count(*) FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id=? AND o.status!='failed'", id)
		if err != nil || n > 0 {
			return false, err
		}
		taken[key] = true
		return true, nil
	}
	// attention records, once per host and entry, why the entry was not adopted.
	attention := func(kind, opKind, id, name, reason string) error {
		requestID := clip("adopt-attention:"+host+":"+kind+":"+id, 200)
		n, err := count("SELECT count(*) FROM operations WHERE request_id=?", requestID)
		if err != nil || n > 0 {
			return err
		}
		now := stamp()
		if _, err = tx.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", random(), host, opKind, requestID, "needs_attention", clip("not adopted from host report: "+reason, 4096), now, now, "system"); err != nil {
			return err
		}
		return auditDetail(tx, "adopt.attention", clip(id, 200), clip(opKind+" "+name+": "+reason, 4096))
	}
	// resolved closes the attention record of an entry that has since been adopted.
	resolved := func(kind, id string) error {
		_, err := tx.Exec("UPDATE operations SET status='succeeded',error='',updated_at=? WHERE request_id=? AND status='needs_attention'", stamp(), clip("adopt-attention:"+host+":"+kind+":"+id, 200))
		return err
	}
	save := func(kind, name, id string, cmd protocol.Command, payload any) error {
		if _, err := c.saveResourceStatus(tx, "system", "", "adopt-"+kind+":"+host+":"+id, cluster, host, name, id, "succeeded", cmd, payload); err != nil {
			return err
		}
		return resolved(kind, id)
	}
	// A repository registered again keeps its earlier detach record beside it: the live entry wins.
	live := map[string]bool{}
	for _, s := range m.Storage {
		live[s.ID] = live[s.ID] || !s.Tombstone
	}
	for _, s := range m.Storage {
		// A remote repository's configuration belongs to its master. Members may report
		// their own access while reconnecting, but that observation must never replace
		// the master's mirrored record or manufacture a second repository row.
		if m.Membership != nil && m.Membership.Valid() == nil && m.Membership.ClusterID == cluster && m.Membership.MasterHostID != host && (protocol.IsClusterSharedStorage(s) || s.ZFSProvisioned) && !s.Tombstone {
			continue
		}
		if s.OperationID == "" {
			s.OperationID = storageOperation[s.ID]
		}
		if s.Tombstone {
			if !live[s.ID] {
				if err = c.mirrorStorageProjection(tx, cluster, host, s); err != nil {
					return err
				}
			}
			continue
		}
		if ok, err := held(s.ID, "storage-register"); err != nil || ok {
			if err != nil {
				return err
			}
			if err = c.mirrorStorageProjection(tx, cluster, host, s); err != nil {
				return err
			}
			continue
		}
		// A Controller-created registration has no repository ID until Core journals it.
		// Match that pending operation before source-conflict checks, then replace the
		// synthetic row with Core's durable identity.
		if s.OperationID != "" {
			var pending int
			if err = tx.QueryRow("SELECT count(*) FROM managed_resources WHERE operation_id=? AND kind='storage-register'", s.OperationID).Scan(&pending); err != nil {
				return err
			}
			if pending > 0 {
				if err = c.mirrorStorageProjection(tx, cluster, host, s); err != nil {
					return err
				}
				continue
			}
		}
		reason := ""
		if !nameValid(s.Name) {
			reason = "invalid storage name"
		} else if err := protocol.ValidateStoredStorageRegistration(s, false); err != nil && (s.Kind != "" || !storagePathValid(s.Path)) {
			reason = "invalid storage registration"
		} else if ok, err := free(s.ID, storageRegistrationKey(s)); err != nil {
			return err
		} else if !ok {
			reason = "storage ID or source already registered"
		}
		if reason != "" {
			if err = attention("storage", "storage-register", s.ID, s.Name, reason); err != nil {
				return err
			}
			continue
		}
		if err = c.mirrorStorageProjection(tx, cluster, host, s); err != nil {
			return err
		}
	}
	for _, n := range m.Networks {
		// Cluster VLAN configuration belongs to the master. Members materialize bridges
		// locally and report access; they must never replace the master's mirrored row.
		if m.Membership != nil && m.Membership.Valid() == nil && m.Membership.ClusterID == cluster && m.Membership.MasterHostID != host && protocol.IsClusterSharedNetwork(n) {
			continue
		}
		// A host's own membership claim is not the authority: a member reporting without a
		// valid membership must not re-home, rename or remove a cluster VLAN that the recorded
		// master of its cluster already mirrors.
		if protocol.IsClusterSharedNetwork(n) || n.Tombstone {
			var owner string
			err := tx.QueryRow("SELECT p.master_host_id FROM managed_resources r JOIN clusters p ON p.id=r.cluster_id WHERE r.id=? AND r.kind='network-register'", n.ID).Scan(&owner)
			if err != nil && err != sql.ErrNoRows {
				return err
			}
			if owner != "" && owner != host {
				continue
			}
		}
		// The report is authenticated as this host's, whoever was master when the network was made.
		n.HostID = host
		// A removed network carries only its identity, so it is answered before any shape
		// check. The mirror is dropped only for the reporting host's own row, which keeps a
		// member's tombstone from deleting the master's cluster VLAN.
		if n.Tombstone {
			if err = c.mirrorNetworkProjection(tx, cluster, host, n); err != nil {
				return err
			}
			continue
		}
		if ok, err := held(n.ID, "network-register"); err != nil || ok {
			if err != nil {
				return err
			}
			// One unusable held row must not fail the whole report: record it the same way
			// an unadoptable entry is recorded and keep the held mirror. The projection keeps
			// the original operation and request, and follows a joined host into its new cluster.
			if !nameValid(n.Name) || !networkRegistrationValid(n) {
				if err = attention("network", "network-register", n.ID, n.Name, "invalid network name or shape"); err != nil {
					return err
				}
				continue
			}
			if err = c.mirrorNetworkProjection(tx, cluster, host, n); err != nil {
				return err
			}
			if err = resolved("network", n.ID); err != nil {
				return err
			}
			continue
		}
		reason := ""
		if !nameValid(n.Name) || !networkRegistrationValid(n) {
			reason = "invalid network name or shape"
		} else if ok, err := free(n.ID, networkKey(n.ID, n.Kind, n.Source)); err != nil {
			return err
		} else if !ok {
			reason = "network ID or source already registered"
		}
		if reason != "" {
			if err = attention("network", "network-register", n.ID, n.Name, reason); err != nil {
				return err
			}
			continue
		}
		if err = c.mirrorNetworkProjection(tx, cluster, host, n); err != nil {
			return err
		}
		// A network the host has since repaired closes its earlier attention record.
		if err = resolved("network", n.ID); err != nil {
			return err
		}
	}
	var recordedMaster string
	_ = tx.QueryRow("SELECT COALESCE(master_host_id,'') FROM clusters WHERE id=?", cluster).Scan(&recordedMaster)
	isMember := (recordedMaster != "" && recordedMaster != host) ||
		(m.Membership != nil && m.Membership.Valid() == nil && m.Membership.ClusterID == cluster && m.Membership.MasterHostID != host)
	isClusterMaster := !isMember && (recordedMaster == "" || recordedMaster == host)
	sharedStorage := map[string]bool{}
	otherClusterStorage := map[string]bool{}
	if rows, qErr := tx.Query("SELECT r.id, r.cluster_id, r.command FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='storage-register' AND o.status='succeeded'"); qErr == nil {
		for rows.Next() {
			var sid, sCluster, raw string
			var cmd protocol.Command
			if rows.Scan(&sid, &sCluster, &raw) != nil {
				continue
			}
			if sCluster != cluster {
				otherClusterStorage[sid] = true
				continue
			}
			if json.Unmarshal([]byte(raw), &cmd) == nil && cmd.Storage != nil && protocol.IsClusterSharedStorage(*cmd.Storage) {
				sharedStorage[sid] = true
			}
		}
		rows.Close()
	}
	for _, s := range m.Storage {
		if !s.Tombstone && protocol.IsClusterSharedStorage(s) && !otherClusterStorage[s.ID] {
			sharedStorage[s.ID] = true
		}
	}
	seenMediaByStorage := map[string]map[string]bool{}
	for _, md := range m.Media {
		// Never let a host adopt or re-home ISOs on a storage repository owned by another cluster
		// (for example, an ejected former member that still has the old cluster's mount attached).
		if otherClusterStorage[md.StorageID] {
			continue
		}
		// ISO library rows on cluster-shared storage belong strictly to the recorded cluster
		// master so a returning former master or member cannot overwrite or duplicate them.
		if sharedStorage[md.StorageID] && !isClusterMaster {
			continue
		}
		if err := mirrorDownloadedMedia(tx, host, md); err != nil {
			return err
		}
		if seenMediaByStorage[md.StorageID] == nil {
			seenMediaByStorage[md.StorageID] = map[string]bool{}
		}
		seenMediaByStorage[md.StorageID][md.ID] = true
		// An interrupted import whose file its own host's Core now reports gives way to the
		// discovered ISO, as a failed one does; its operation stays in the task history.
		replaceInterrupted := false
		if ok, err := held(md.ID, "iso-import"); err != nil || ok {
			if err != nil {
				return err
			}
			var rowCluster, owner, opStatus string
			if err = tx.QueryRow("SELECT r.cluster_id, r.host_id, o.status FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id=? AND r.kind='iso-import'", md.ID).Scan(&rowCluster, &owner, &opStatus); err != nil {
				return err
			}
			owns := owner == host || (rowCluster == cluster && isClusterMaster && sharedStorage[md.StorageID])
			if opStatus != "needs_attention" || !owns {
				if opStatus == "succeeded" && owns {
					if err = c.mirrorMediaProjection(tx, cluster, host, md); err != nil {
						return err
					}
				}
				continue
			}
			replaceInterrupted = true
		}
		reason := ""
		if !identifierValid(md.ID) || !nameValid(md.Name) || filepath.Base(md.Name) != md.Name || !strings.HasSuffix(strings.ToLower(md.Name), ".iso") || md.SizeBytes < 32774 || (md.SHA256 != "" && !sha256Hex(md.SHA256)) || (md.File != "" && !protocol.ValidISORelPath(md.File)) {
			reason = "invalid ISO name, path, size or SHA-256"
		} else if _, e := c.readyStorageForHost(tx, md.StorageID, cluster, host); e != nil {
			reason = "storage " + clip(md.StorageID, 64) + " is not adopted on this host"
		} else {
			if replaceInterrupted {
				if _, err = tx.Exec("DELETE FROM managed_resources WHERE id=? AND kind='iso-import'", md.ID); err != nil {
					return err
				}
			}
			if ok, err := free(md.ID, "id:"+md.ID); err != nil {
				return err
			} else if !ok {
				reason = "ISO ID already held by another resource"
			}
		}
		if reason != "" {
			if err = attention("media", "iso-import", md.ID, md.Name, reason); err != nil {
				return err
			}
			continue
		}
		// Drop any leftover failed iso-import row for the same deterministic file ID so
		// managed_resources.id PRIMARY KEY never collides when the file appears on storage.
		if _, err = tx.Exec("DELETE FROM managed_resources WHERE id=? AND kind='iso-import' AND operation_id IN (SELECT id FROM operations WHERE status='failed')", md.ID); err != nil {
			return err
		}
		opID := random()
		v := mediaRequest{RequestID: "adopt-media:" + host + ":" + md.ID + ":" + opID[:16], StorageID: md.StorageID, Name: md.Name, SizeBytes: md.SizeBytes, SHA256: md.SHA256}
		cmd := protocol.Command{OperationID: opID, Kind: "iso-import", Media: &protocol.Media{ID: md.ID, ClusterID: cluster, HostID: host, StorageID: md.StorageID, Name: md.Name, File: md.File, SizeBytes: md.SizeBytes, SHA256: md.SHA256, OperationID: opID, Status: "succeeded"}}
		if _, err = c.saveResourceStatus(tx, "system", "", v.RequestID, cluster, host, md.Name, md.ID, "succeeded", cmd, v); err != nil {
			return err
		}
		if err = resolved("media", md.ID); err != nil {
			return err
		}
	}
	// An ISO Core removed in this report leaves at once: a share too large to scan completely would
	// otherwise never prune it.
	for opID := range settledOps {
		if _, err = tx.Exec("DELETE FROM managed_resources WHERE kind='iso-import' AND cluster_id=? AND id IN (SELECT json_extract(command,'$.resource_lifecycle.resource_id') FROM managed_resources WHERE kind='media-remove' AND operation_id=? AND host_id=?)", cluster, opID, host); err != nil {
			return err
		}
	}
	// A repository its host detached is scanned no more, so its ISOs leave with it. Only the recorded
	// master speaks for a shared repository, and a repository still registered here is not detached.
	for _, st := range m.Storage {
		if !st.Tombstone || st.HostID != host || otherClusterStorage[st.ID] || (sharedStorage[st.ID] && !isClusterMaster) {
			continue
		}
		var live int
		if err = tx.QueryRow("SELECT count(*) FROM managed_resources WHERE id=? AND kind='storage-register'", st.ID).Scan(&live); err != nil {
			return err
		}
		if live > 0 {
			continue
		}
		if _, err = tx.Exec("DELETE FROM managed_resources WHERE kind='iso-import' AND cluster_id=? AND json_extract(command,'$.media.storage_id')=?", cluster, st.ID); err != nil {
			return err
		}
	}
	// Prune mirrored succeeded ISOs that are no longer present on storages this host cleanly scanned.
	// Skip rows whose operation settled in this same report so a cached pre-upload scan cannot prune
	// a newly published ISO before Core's next StorageMonitor probe completes.
	for _, storageID := range m.MediaScannedStorages {
		if otherClusterStorage[storageID] || (sharedStorage[storageID] && !isClusterMaster) {
			continue
		}
		seen := seenMediaByStorage[storageID]
		query := "SELECT r.id, r.operation_id FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='iso-import' AND r.cluster_id=? AND o.status='succeeded' AND json_extract(r.command,'$.media.storage_id')=?"
		args := []any{cluster, storageID}
		if !sharedStorage[storageID] {
			query += " AND r.host_id=?"
			args = append(args, host)
		}
		rows, qErr := tx.Query(query, args...)
		if qErr != nil {
			return qErr
		}
		var stale []string
		for rows.Next() {
			var mid, opID string
			if rows.Scan(&mid, &opID) == nil && !seen[mid] && !settledOps[opID] {
				stale = append(stale, mid)
			}
		}
		rows.Close()
		for _, mid := range stale {
			if _, err = tx.Exec("DELETE FROM managed_resources WHERE id=? AND kind='iso-import' AND cluster_id=?", mid, cluster); err != nil {
				return err
			}
		}
	}
	// The cluster master's cluster/vms.json names each VM's owner; a move changes it there first.
	// Only the master this Controller records may rehome: a former master returning with a
	// stale file still claims to be master.
	if m.ClusterVMOwnersReported && m.Membership != nil && m.Membership.Valid() == nil && m.Membership.ClusterID == cluster && m.Membership.MasterHostID == host {
		var recorded string
		if err = tx.QueryRow("SELECT COALESCE(master_host_id,'') FROM clusters WHERE id=?", cluster).Scan(&recorded); err != nil {
			return err
		}
		if recorded == host {
			if err = rehomeVMs(tx, cluster, m.ClusterVMOwners); err != nil {
				return err
			}
			if err = rehomeCrossSite(tx, host, m); err != nil {
				return err
			}
			if err = dropUnreportedVMs(tx, cluster, host, m, vmDefinitionChanged); err != nil {
				return err
			}
		}
	}
	missing := map[string]bool{}
	for _, id := range m.MissingVMs {
		missing[id] = true
	}
	for _, tomb := range m.DeletedVMs {
		if err = c.mirrorVMTombstone(tx, cluster, host, tomb); err != nil {
			return err
		}
	}
	for _, s := range m.VMs {
		if ok, err := held(s.ID, "vm-create"); err != nil || ok {
			if err != nil {
				return err
			}
			// Held: the host's current definition is the truth, so the mirror follows it.
			changed, err := c.refreshVM(tx, cluster, host, s)
			if err != nil {
				return err
			}
			*vmDefinitionChanged = *vmDefinitionChanged || changed
			continue
		}
		reason := ""
		if protocol.ValidateVMSpec(s) != nil || s.CPU.Count > 64 || s.Memory.SizeMiB > 262144 {
			reason = "invalid VM name or settings"
		} else if missing[s.ID] {
			reason = "VM definition is missing from libvirt on the host"
		}
		for _, d := range s.Disks {
			if _, e := registeredStorageForHost(tx, d.StorageID, cluster, host); e != nil && reason == "" {
				reason = "storage " + clip(d.StorageID, 64) + " is not adopted on this host"
			}
		}
		for _, n := range s.NICs {
			network, e := registeredNetworkForHost(tx, n.NetworkID, cluster, host)
			if e == nil && network.Network.Kind == "vlan" {
				_, e = c.readyNetworkForHost(tx, n.NetworkID, cluster, host)
			}
			if e != nil && reason == "" {
				reason = "network " + clip(n.NetworkID, 64) + " is not adopted on this host"
			}
		}
		for _, id := range []string{s.MediaID, s.DriversMediaID} {
			if _, e := c.readyMediaForHost(tx, id, cluster, host); id != "" && e != nil && reason == "" {
				reason = "ISO " + clip(id, 64) + " is not adopted on this host"
			}
		}
		if reason == "" {
			if err = moveFailedVMCreateRecord(tx, s.ID); err != nil {
				return err
			}
			if ok, err := free(s.ID, "vm:"+s.Name); err != nil {
				return err
			} else if !ok {
				reason = "VM ID or name already held in the cluster"
			}
		}
		if reason != "" {
			if err = attention("vm", "vm-create", s.ID, s.Name, reason); err != nil {
				return err
			}
			continue
		}
		spec := s
		spec.ClusterID, spec.HostID = cluster, host
		// Start after creation is a one-shot creation action, not part of the VM definition:
		// the creation it belonged to already finished, so a new Controller never repeats it.
		spec.StartAfterCreate = false
		payload := spec
		payload.ID = ""
		v := createVMRequest{RequestID: "adopt-vm:" + host + ":" + s.ID, VMCreateSpec: payload}
		cmd := protocol.Command{OperationID: random(), Kind: "vm-create", VM: &spec}
		if err = save("vm", s.Name, s.ID, cmd, v); err != nil {
			return err
		}
		*vmDefinitionChanged = true
	}
	if err = c.adoptAppliances(tx, host, cluster, inv, attention, resolved); err != nil {
		return err
	}
	// The host's operation ID is the Controller's when this Controller issued it; only a
	// replaced Controller lacks the row. Journal-only commands, snapshots and backups
	// use host-scoped projection IDs so two hosts cannot hide each other's rows.
	known := map[string]bool{}
	for start := 0; start < len(m.Outcomes); start += 10000 {
		batch := m.Outcomes[start:min(start+10000, len(m.Outcomes))]
		ids, requests := make([]any, 0, len(batch)*2), make([]any, 0, len(batch))
		for _, o := range batch {
			ids = append(ids, o.OperationID)
			ids = append(ids, adoptedOutcomeOperationID(host, o.Kind, o.OperationID))
			requests = append(requests, "adopt-outcome:"+host+":"+o.OperationID)
		}
		idMarks := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
		requestMarks := strings.TrimSuffix(strings.Repeat("?,", len(requests)), ",")
		rows, err := tx.Query("SELECT id,request_id FROM operations WHERE id IN ("+idMarks+") OR request_id IN ("+requestMarks+")", append(ids, requests...)...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, request string
			if err = rows.Scan(&id, &request); err != nil {
				rows.Close()
				return err
			}
			known[id], known[request] = true, true
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
	}
	observed := make([]any, 0, len(m.Outcomes))
	for _, o := range m.Outcomes {
		observed = append(observed, "adopt-outcome:"+host+":"+o.OperationID)
	}
	// A Core-queued mirror stays dispatched only while Core reports it. Once Core has been
	// silent for a grace period its outcome is unknown, not succeeded: flag it for the
	// operator and leave the Core journal as the authority.
	silent := append([]any{stamp(), host, "adopt-outcome:" + host + ":%", time.Now().UTC().Add(-adoptedQueuedGrace).Format(time.RFC3339Nano)}, observed...)
	if _, err := tx.Exec("UPDATE operations SET status='needs_attention',error='the host no longer reports this task; check the host''s history for its outcome',updated_at=? WHERE host_id=? AND status IN ('dispatched','running') AND request_id LIKE ? AND updated_at<? AND request_id NOT IN ("+strings.TrimSuffix(strings.Repeat("?,", len(m.Outcomes)), ",")+")", silent...); err != nil {
		return err
	}
	// A host this Controller last heard from before the grace may be a master that was replaced or
	// a member that is off. The cluster's current master reports on requests that host took; that
	// journal is the authority: what it reports settles the row, and what it does not report is
	// flagged as unknown, never assumed to have run.
	owners, former := []any{host}, []any{}
	if tx.QueryRow("SELECT 1 FROM clusters WHERE id=? AND master_host_id=?", cluster, host).Scan(new(int)) == nil {
		rows, err := tx.Query("SELECT id FROM hosts WHERE cluster_id=? AND id<>? AND last_seen<?", cluster, host, time.Now().UTC().Add(-adoptedQueuedGrace).Format(time.RFC3339Nano))
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err = rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			owners, former = append(owners, id), append(former, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
	}
	ownerMarks := strings.TrimSuffix(strings.Repeat("?,", len(owners)), ",")
	if len(former) > 0 {
		args := append(append([]any{stamp()}, former...), time.Now().UTC().Add(-adoptedQueuedGrace).Format(time.RFC3339Nano))
		for _, o := range m.Outcomes {
			args = append(args, o.OperationID)
		}
		if _, err := tx.Exec("UPDATE operations SET status='needs_attention',error='outcome unknown: the host has not reported for a while and the cluster master has no result; check the host''s history before retrying',updated_at=? WHERE status IN ('dispatched','running') AND host_id IN ("+strings.TrimSuffix(strings.Repeat("?,", len(former)), ",")+") AND updated_at<? AND request_id NOT LIKE 'adopt-outcome:%' AND id NOT IN ("+strings.TrimSuffix(strings.Repeat("?,", len(m.Outcomes)), ",")+")", args...); err != nil {
			return err
		}
	}
	for _, o := range m.Outcomes {
		// A creation's automatic start reports as <operation>:start.
		if !identifierValid(strings.TrimSuffix(o.OperationID, ":start")) || !adoptableOutcomeKind(o.Kind) || (o.Status != "queued" && o.Status != "running" && o.Status != "succeeded" && o.Status != "failed" && o.Status != "needs_attention") {
			continue
		}
		// A successful Core import can still conflict with another cluster's disposable mirror.
		if o.Kind == "storage-register" {
			conflicts, err := count("SELECT count(*) FROM managed_resources WHERE id=? AND kind='storage-register' AND cluster_id<>? AND host_id<>?", o.ID, cluster, host)
			if err != nil {
				return err
			}
			// Only a successful repository mirror clears a recorded collision; fallback outcomes may have no ID.
			if conflicts == 0 {
				conflicts, err = count("SELECT count(*) FROM operations WHERE host_id=? AND kind='storage-register' AND (id=? OR request_id=?) AND status='needs_attention' AND error=?", host, o.OperationID, "adopt-outcome:"+host+":"+o.OperationID, storageProjectionCollision)
				if err != nil {
					return err
				}
			}
			if conflicts > 0 {
				o.Status, o.Error = "needs_attention", storageProjectionCollision
			}
		}
		created, updated := stamp(), stamp()
		if !o.RequestedAt.IsZero() {
			created = o.RequestedAt.UTC().Format(time.RFC3339Nano)
		} else if !o.ObservedAt.IsZero() {
			created = o.ObservedAt.UTC().Format(time.RFC3339Nano)
		}
		// Active mirrors keep the local last-report clock for the existing silence grace.
		// Settled history retains Core's event time instead of its import/report time.
		if o.Status != "queued" && o.Status != "running" {
			if !o.ObservedAt.IsZero() {
				updated = o.ObservedAt.UTC().Format(time.RFC3339Nano)
			} else if !o.RequestedAt.IsZero() {
				updated = created
			}
		}
		requestID := "adopt-outcome:" + host + ":" + o.OperationID
		knownOwnOperation := known[o.OperationID]
		// Core or projection IDs can equal another host's or kind's
		// operation ID. Only this host's matching Controller command is its own;
		// otherwise the outcome needs a separate adopted mirror.
		if adoptedOutcomeOperationID(host, o.Kind, o.OperationID) != o.OperationID && knownOwnOperation {
			var owned int
			if err = tx.QueryRow("SELECT count(*) FROM operations op WHERE op.id=? AND op.host_id IN ("+ownerMarks+") AND op.kind=? AND op.request_id NOT LIKE 'adopt-outcome:%'", slices.Concat([]any{o.OperationID}, owners, []any{o.Kind})...).Scan(&owned); err != nil {
				return err
			}
			knownOwnOperation = owned > 0
		}
		// A Core recovery outcome for this Controller's own operation is authoritative too.
		// Restrict the update to its immutable id/kind/host and nonterminal states so a
		// stale or cross-host report cannot alter a completed operation. Snapshot kinds use
		// the same path when this Controller issued the operation id.
		if knownOwnOperation && o.Status != "queued" {
			if _, err = tx.Exec("UPDATE operations SET status=?,error=?,updated_at=? WHERE id=? AND host_id IN ("+ownerMarks+") AND kind=? AND status IN ('queued','dispatched','running','needs_attention')", slices.Concat([]any{o.Status, clip(o.Error, 4096), updated, o.OperationID}, owners, []any{o.Kind})...); err != nil {
				return err
			}
		}
		// Every matching queued observation refreshes the silence clock, even when
		// Core's reason is unchanged. Observing queued work is not a settlement.
		if knownOwnOperation && o.Status == "queued" {
			if _, err = tx.Exec("UPDATE operations SET error=CASE WHEN status='needs_attention' THEN error ELSE ? END,updated_at=? WHERE id=? AND host_id=? AND kind=? AND status IN ('queued','dispatched','running','needs_attention')", clip(o.Error, 4096), stamp(), o.OperationID, host, o.Kind); err != nil {
				return err
			}
		}
		// Adopted tasks are passive mirrors: only Core moves them, and they are never
		// dispatched by this Controller. Terminal history must not regress to queued.
		if known[requestID] && o.Status == "queued" {
			if _, err = tx.Exec("UPDATE operations SET error=CASE WHEN status='needs_attention' THEN error ELSE ? END,updated_at=? WHERE host_id=? AND kind=? AND request_id=? AND status IN ('queued','dispatched','running','needs_attention')", clip(o.Error, 4096), stamp(), host, o.Kind, requestID); err != nil {
				return err
			}
		}
		if known[requestID] && o.Status != "queued" {
			if _, err = tx.Exec("UPDATE operations SET status=?,error=?,updated_at=? WHERE host_id=? AND kind=? AND request_id=? AND status IN ('queued','dispatched','running','needs_attention')", o.Status, clip(o.Error, 4096), updated, host, o.Kind, requestID); err != nil {
				return err
			}
		}
		// Also repair dates on an earlier passive import once Core offers timestamps;
		// repeated identical history does not become a new error in the task dock.
		if known[requestID] && o.Status != "queued" && o.Status != "running" && (!o.RequestedAt.IsZero() || !o.ObservedAt.IsZero()) {
			if _, err = tx.Exec("UPDATE operations SET created_at=?,updated_at=? WHERE host_id=? AND kind=? AND request_id=? AND status=?", created, updated, host, o.Kind, requestID, o.Status); err != nil {
				return err
			}
		}
		if knownOwnOperation || known[requestID] {
			continue
		}
		controllerID := adoptedOutcomeOperationID(host, o.Kind, o.OperationID)
		if known[controllerID] {
			kind := "operation"
			if snapshotOutcomeKind(o.Kind) {
				kind = "snapshot"
			}
			if backupOutcomeKind(o.Kind) {
				kind = "backup"
			}
			if err = attention(kind, o.Kind, o.OperationID, o.Name, "adopted "+kind+" operation ID conflicts with existing history"); err != nil {
				return err
			}
			continue
		}
		// Core already holds a queued outcome, so the mirror is never Controller-queued:
		// that would make the agent's result for it a 409 and block the host's queue.
		status := o.Status
		if status == "queued" {
			status = "dispatched"
		}
		if _, err = tx.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", controllerID, host, o.Kind, requestID, status, clip(o.Error, 4096), created, updated, "system"); err != nil {
			return err
		}
		known[controllerID], known[requestID] = true, true
		if err = auditDetail(tx, "adopt.outcome", clip(o.ID, 200), clip(o.Kind+" "+o.Name+" "+o.Status+": "+o.Error, 4096)); err != nil {
			return err
		}
	}
	return nil
}

func adoptedSnapshotOperationID(host, coreOperationID string) string {
	digest := sha256.Sum256([]byte(host + "\x00" + coreOperationID))
	return "snapshot-" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func adoptedBackupOperationID(host, coreOperationID string) string {
	digest := sha256.Sum256([]byte(host + "\x00backup\x00" + coreOperationID))
	return "backup-" + base64.RawURLEncoding.EncodeToString(digest[:])
}

// Keep the established resource projection IDs; journal-only public commands use a
// separate host-scoped namespace, so identical Core IDs on different hosts coexist.
func adoptedOutcomeOperationID(host, kind, coreID string) string {
	if snapshotOutcomeKind(kind) {
		return adoptedSnapshotOperationID(host, coreID)
	}
	if backupOutcomeKind(kind) {
		return adoptedBackupOperationID(host, coreID)
	}
	switch kind {
	case "storage-register", "storage-update", "storage-recheck", "storage-detach", "storage-credential-retire", "network-register", "network-remove", "network-update", "network-map", "iso-import", "media-remove", "vm-create", "vm-update", "vm-power", "vm-delete", "vm-media", "vm-disk-detach", "vm-disk-migrate", "vm-disk-attach", "vm-release-retained":
		return coreID
	}
	digest := sha256.Sum256([]byte(host + "\x00outcome\x00" + coreID))
	return "outcome-" + base64.RawURLEncoding.EncodeToString(digest[:])
}

// Adoption is broader than resource reconstruction. These are passive command
// receipts, not payloads to execute. Peer-only join/reconcile and refresh-inventory
// deliberately have no public task history projection.
func adoptableOutcomeKind(kind string) bool {
	switch kind {
	case "cluster-member-join", "cluster-storage-reconcile", "refresh-inventory":
		return false
	case "storage-zfs-provision", "storage-zfs-replace", "storage-import-vms", "host-image-update", "host-system-disk-replace", "cluster-migrate", protocol.CrossSiteKindMigrate, protocol.CrossSiteKindCancel, protocol.CrossSiteKindCleanup:
		return true
	}
	return managedKind(kind)
}

var snapshotOutcomeKinds = []string{"snapshot-create", "snapshot-revert", "snapshot-delete", "snapshot-metadata", "snapshot-clone"}

var backupOutcomeKinds = []string{
	"backup-now", "backup-restore-as-new", "backup-restore-replace",
	"backup-repository-register", "backup-repository-test", "backup-repository-forget", "backup-orphan-cleanup",
	"backup-policy-upsert", "backup-policy-pause", "backup-policy-delete", "backup-policy-run-now",
	"backup-protect", "backup-repository-refresh",
	"snapshot-policy-upsert", "snapshot-policy-pause", "snapshot-policy-delete",
	protocol.BackupKindAppBackupNow, protocol.BackupKindAppRestoreReplace, protocol.BackupKindAppRestoreRecreate,
}

func snapshotOutcomeKind(kind string) bool { return slices.Contains(snapshotOutcomeKinds, kind) }

func backupOutcomeKind(kind string) bool { return slices.Contains(backupOutcomeKinds, kind) }

// adoptedQueuedGrace is how long Core may stay silent about a queued mirror before it needs attention.
const adoptedQueuedGrace = 10 * time.Minute

// adoptAppliances rebuilds the appliances rows from the host's deploy journal. A row is
// inserted when the host observes the VM through healthy libvirt; a row held by a revoked
// host moves to the reporting host. POST /api/v1/appliances/adopt stays the handoff's path
// and replays as already adopted once the report has inserted the row.
func (c *Controller) adoptAppliances(tx *sql.Tx, host, cluster string, inv *protocol.Inventory, attention func(kind, opKind, id, name, reason string) error, resolved func(kind, id string) error) error {
	libvirt := false
	for _, check := range inv.Checks {
		if check.Name == "libvirt" && check.Status == "healthy" {
			libvirt = true
		}
	}
	observed := map[string]bool{}
	for _, vm := range inv.VMs {
		observed[strings.ToLower(vm.ID)] = true
	}
	for _, ap := range inv.Managed.Appliances {
		reason := ""
		if !applianceUUID(ap.ID) || !nameValid(ap.Name) || !nameValid(ap.RequestID) || ap.Role != "controller" {
			reason = "invalid appliance record"
		} else if !observed[ap.ID] {
			if !libvirt {
				continue // unknown, not absent: the next healthy observation decides
			}
			reason = "the host has a record of this VM but libvirt does not list it"
		} else if n := 0; tx.QueryRow("SELECT count(*) FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id=? AND o.status!='failed'", ap.ID).Scan(&n) == nil && n > 0 {
			reason = "Nex already manages this VM"
		}
		if reason != "" {
			if err := attention("appliance", "vm-create", ap.ID, ap.Name, "Controller appliance: "+reason); err != nil {
				return err
			}
			continue
		}
		var oldID, oldHost, oldCluster string
		var oldRevoked bool
		err := tx.QueryRow("SELECT a.id,a.host_id,a.cluster_id,h.revoked FROM appliances a JOIN hosts h ON h.id=a.host_id WHERE a.id=? OR a.request_id=? LIMIT 1", ap.ID, ap.RequestID).Scan(&oldID, &oldHost, &oldCluster, &oldRevoked)
		switch {
		case err == sql.ErrNoRows:
			if _, err = tx.Exec("INSERT INTO appliances VALUES(?,?,?,?,?)", ap.ID, cluster, host, strings.TrimSpace(ap.Name), ap.RequestID); err != nil {
				return err
			}
			if err = c.audit(tx, "system", "", "appliance.adopt", ap.ID); err != nil {
				return err
			}
		case err != nil:
			return err
		case oldID != ap.ID:
			if err = attention("appliance", "vm-create", ap.ID, ap.Name, "Controller appliance: request_id already belongs to another appliance"); err != nil {
				return err
			}
			continue
		case oldHost != host && !oldRevoked:
			if err = attention("appliance", "vm-create", ap.ID, ap.Name, "Controller appliance: owned by another active host"); err != nil {
				return err
			}
			continue
		case oldHost != host || oldCluster != cluster:
			if _, err = tx.Exec("UPDATE appliances SET cluster_id=?,host_id=? WHERE id=?", cluster, host, ap.ID); err != nil {
				return err
			}
			if err = c.audit(tx, "system", "", "appliance.adopt", ap.ID); err != nil {
				return err
			}
		}
		if err = resolved("appliance", ap.ID); err != nil {
			return err
		}
	}
	return nil
}

func managedKind(kind string) bool {
	switch kind {
	case "bond-network-cancel":
		return true
	case "bond-create", "bond-update", "bond-remove", "bond-network-create", "bond-network-resume", "storage-register", "storage-update", "storage-recheck", "storage-detach", "storage-credential-retire", "network-register", "network-remove", "network-update", "network-map", "iso-import", "media-remove", "vm-create", "vm-update", "snapshot-create", "snapshot-revert", "snapshot-delete", "snapshot-metadata", "snapshot-clone", "snapshot-policy-upsert", "snapshot-policy-pause", "snapshot-policy-delete", "backup-now", "backup-restore-as-new", "backup-restore-replace", "backup-repository-register", "backup-repository-test", "backup-repository-forget", "backup-orphan-cleanup", "backup-policy-upsert", "backup-policy-pause", "backup-policy-delete", "backup-policy-run-now", "backup-protect", "backup-repository-refresh", "vm-power", "vm-delete", "vm-media", "vm-disk-detach", "vm-disk-migrate", "vm-disk-attach", "vm-release-retained", "cluster-join", "cluster-maintenance", "cluster-update", "cluster-transfer", "cluster-promote", "cluster-snapshot-settle", "cluster-controller-handover", "cluster-rename", "cluster-tag-colour", "cluster-ha", "cluster-ha-approval", "management-network":
		return true
	case "cluster-recover":
		return true
	case "cluster-evacuate", "cluster-host-power":
		return true
	case protocol.BackupKindAppBackupNow, protocol.BackupKindAppRestoreReplace, protocol.BackupKindAppRestoreRecreate:
		return true
	}
	return slices.Contains(protocol.AppsCommandKinds, kind)
}

// clip bounds host-supplied text stored in Controller rows.
func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	for len(s) > n {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}
func auditDetail(tx *sql.Tx, action, id, detail string) error {
	_, err := tx.Exec("INSERT INTO audit(actor,action,resource_id,created_at,detail) VALUES('system',?,?,?,?)", action, id, stamp(), detail)
	return err
}

// hostInventory returns the last observed inventory; an absent report decodes as empty.
func hostInventory(tx *sql.Tx, host string) (protocol.Inventory, error) {
	var raw sql.NullString
	var inv protocol.Inventory
	if err := tx.QueryRow("SELECT inventory FROM hosts WHERE id=?", host).Scan(&raw); err != nil {
		return inv, err
	}
	if raw.Valid {
		json.Unmarshal([]byte(raw.String), &inv)
	}
	return inv, nil
}

// uplinkObserved refuses uplinks the host has not reported as a physical NIC or bond, so a
// typo fails immediately instead of as a queued host task.
func uplinkObserved(inv protocol.Inventory, uplink string) error {
	for _, nic := range inv.NICs {
		if nic.Name == uplink {
			if nic.Kind == "" || nic.Kind == "physical" || nic.Kind == "bond" {
				return nil
			}
			return fmt.Errorf("uplink %s is a %s interface; choose a physical NIC or bond", uplink, nic.Kind)
		}
	}
	return fmt.Errorf("uplink %s has not been observed on this host", uplink)
}

// sharedBridgesUsable checks shared network rows an operator added or changed against what each
// host reports, so a mistake is refused here instead of as a queued host task. self is the network
// being edited. Core decides again.
func (c *Controller) sharedBridgesUsable(tx *sql.Tx, cluster, self string, bridges []protocol.HostBridge) error {
	if len(bridges) == 0 {
		return nil
	}
	rows, err := tx.Query("SELECT r.command FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='network-register' AND r.cluster_id=? AND r.id<>? AND o.status NOT IN ('failed','needs_attention')", cluster, self)
	if err != nil {
		return fmt.Errorf("network lookup failed")
	}
	defer rows.Close()
	var others []protocol.NetworkRegistration
	for rows.Next() {
		var raw string
		var cmd protocol.Command
		if rows.Scan(&raw) != nil || json.Unmarshal([]byte(raw), &cmd) != nil {
			return fmt.Errorf("network lookup failed")
		}
		if cmd.Network != nil {
			others = append(others, *cmd.Network)
		}
	}
	if rows.Err() != nil {
		return fmt.Errorf("network lookup failed")
	}
	rows.Close()
	for _, row := range bridges {
		refusal := c.managedHost(tx, cluster, row.HostID)
		host, err := c.loadHostRow(tx, row.HostID)
		if refusal != nil {
			// Name only a host of this cluster; any other ID gets the plain refusal.
			if err == nil && host.clusterID == cluster {
				return fmt.Errorf("host %s is offline; leave it out or try again when it is online", host.hostname)
			}
			return refusal
		}
		if err != nil {
			return fmt.Errorf("inventory unavailable")
		}
		if err = protocol.BridgeObserved(host.inventory.NICs, host.hostname, row.Bridge); err != nil {
			return err
		}
		for _, other := range others {
			if protocol.LocalBridge(other, row.HostID) == row.Bridge {
				return fmt.Errorf("bridge %s on host %s is already in shared network %s; choose another bridge", row.Bridge, host.hostname, other.Name)
			}
		}
	}
	return nil
}
func readyResource(tx *sql.Tx, id, kind, cluster, host string) (protocol.Command, error) {
	var raw, status string
	var cmd protocol.Command
	err := tx.QueryRow("SELECT r.command,o.status FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id=? AND r.kind=? AND r.cluster_id=? AND r.host_id=?", id, kind, cluster, host).Scan(&raw, &status)
	if err != nil || status != "succeeded" {
		return cmd, fmt.Errorf("selected resource must be verified on the selected host and cluster")
	}
	err = json.Unmarshal([]byte(raw), &cmd)
	return cmd, err
}

// storageUnavailable refuses storage the selected host cannot use, naming both; stale says the
// host's last check of it is too old.
func storageUnavailable(tx *sql.Tx, name, host string, stale bool) error {
	hostname := host
	tx.QueryRow("SELECT hostname FROM hosts WHERE id=? AND hostname<>''", host).Scan(&hostname)
	if stale {
		return fmt.Errorf("storage %s is not verified on host %s yet; wait for its next report", name, hostname)
	}
	return fmt.Errorf("storage %s is not available on host %s; pick one that host can use", name, hostname)
}

// Existing VM adoption needs the registration, even when access is stale or unavailable.
func registeredStorageForHost(tx *sql.Tx, id, cluster, host string) (protocol.Command, error) {
	var raw, status string
	var cmd protocol.Command
	err := tx.QueryRow("SELECT r.command,o.status FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id=? AND r.kind='storage-register' AND r.cluster_id=?", id, cluster).Scan(&raw, &status)
	if err == nil {
		err = json.Unmarshal([]byte(raw), &cmd)
	}
	if err != nil || status != "succeeded" || cmd.Storage == nil {
		name := id
		if cmd.Storage != nil && cmd.Storage.Name != "" {
			name = cmd.Storage.Name
		}
		return cmd, storageUnavailable(tx, name, host, false)
	}
	if cmd.Storage.HostID != host && !protocol.IsClusterSharedStorage(*cmd.Storage) && !cmd.Storage.ZFSProvisioned {
		return cmd, storageUnavailable(tx, cmd.Storage.Name, host, false)
	}
	return cmd, nil
}

// Readiness gates placement; adopting an existing VM grants no disk access.
func (c *Controller) readyStorageForHost(tx *sql.Tx, id, cluster, host string) (protocol.Command, error) {
	cmd, err := registeredStorageForHost(tx, id, cluster, host)
	if err != nil {
		return cmd, err
	}
	s := cmd.Storage
	if s.ZFSProvisioned {
		now := time.Now()
		stale := false
		for _, access := range s.ZFSHostAccess {
			if access.HostID == host && access.Readable && access.Writable && access.Error == "" && access.Path != "" && !access.ObservedAt.IsZero() && !access.ObservedAt.After(now) {
				if now.Sub(access.ObservedAt) <= c.cfg.StaleAfter {
					return cmd, nil
				}
				stale = true
			}
		}
		return cmd, storageUnavailable(tx, s.Name, host, stale)
	}
	if s.HostID == host {
		return cmd, nil
	}
	now := time.Now()
	stale := false
	for _, access := range s.MemberAccess {
		if access.RepositoryID == s.ID && access.HostID == host && access.Generation == s.Generation && access.Identity != "" && access.Readable && access.Writable && access.QEMUWritable && access.Locking && access.Error == "" && !access.ObservedAt.IsZero() && !access.ObservedAt.After(now) {
			if now.Sub(access.ObservedAt) <= c.cfg.StaleAfter {
				return cmd, nil
			}
			stale = true
		}
	}
	return cmd, storageUnavailable(tx, s.Name, host, stale)
}

func registeredNetworkForHost(tx *sql.Tx, id, cluster, host string) (protocol.Command, error) {
	var raw, status string
	var cmd protocol.Command
	if err := tx.QueryRow("SELECT r.command,o.status FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id=? AND r.kind='network-register' AND r.cluster_id=?", id, cluster).Scan(&raw, &status); err != nil || status != "succeeded" || json.Unmarshal([]byte(raw), &cmd) != nil || cmd.Network == nil {
		return cmd, fmt.Errorf("selected resource must be verified on the selected host and cluster")
	}
	if cmd.Network.HostID != host && !protocol.IsClusterSharedNetwork(*cmd.Network) {
		return cmd, fmt.Errorf("selected resource must be verified on the selected host and cluster")
	}
	return cmd, nil
}

// Readiness gates placement, while existing VM adoption needs only a private or shared registration.
func (c *Controller) readyNetworkForHost(tx *sql.Tx, id, cluster, host string) (protocol.Command, error) {
	cmd, err := registeredNetworkForHost(tx, id, cluster, host)
	if err != nil {
		return cmd, err
	}
	n := cmd.Network
	if n.Kind == "private" {
		inventory, err := hostInventory(tx, n.HostID)
		if err != nil || inventory.Managed == nil || inventory.Managed.Membership == nil || inventory.Managed.Membership.Valid() != nil {
			return cmd, fmt.Errorf("private network readiness is unavailable")
		}
		c.mu.Lock()
		seen := c.membershipSeen[n.HostID]
		c.mu.Unlock()
		if privateNetworkReady(*n, host, inventory.Managed.Membership.Generation, time.Since(seen), c.cfg.StaleAfter) {
			return cmd, nil
		}
		return cmd, fmt.Errorf("the private network is not verified on the selected host yet; wait for its check to finish")
	}
	// The master has an access row for a shared network too, and may be left out of it.
	if n.HostID == host && n.Kind != "shared" {
		return cmd, nil
	}
	if n.Kind == "shared" && protocol.LocalBridge(*n, host) == "" {
		return cmd, fmt.Errorf("network %s does not include the selected host", n.Name)
	}
	generation := protocol.NetworkGeneration(*n)
	now := time.Now()
	for _, access := range n.MemberAccess {
		if access.NetworkID == n.ID && access.HostID == host && access.Generation == generation && access.UplinkPresent && access.Bridge != "" && access.Error == "" && !access.ObservedAt.IsZero() && !access.ObservedAt.After(now) && now.Sub(access.ObservedAt) <= c.cfg.StaleAfter {
			return cmd, nil
		}
	}
	return cmd, fmt.Errorf("selected resource must be verified on the selected host and cluster")
}

// readyMediaForHost accepts an ISO when it is registered on that host, or when it lives
// on cluster-shared storage that this host has verified healthy access to.
func (c *Controller) readyMediaForHost(tx *sql.Tx, id, cluster, host string) (protocol.Command, error) {
	if id == "" {
		return protocol.Command{}, fmt.Errorf("selected resource must be verified on the selected host and cluster")
	}
	if cmd, err := readyResource(tx, id, "iso-import", cluster, host); err == nil {
		return cmd, nil
	}
	var raw, status string
	var cmd protocol.Command
	if err := tx.QueryRow("SELECT r.command,o.status FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id=? AND r.kind='iso-import' AND r.cluster_id=?", id, cluster).Scan(&raw, &status); err != nil || status != "succeeded" || json.Unmarshal([]byte(raw), &cmd) != nil || cmd.Media == nil {
		return cmd, fmt.Errorf("selected resource must be verified on the selected host and cluster")
	}
	md := cmd.Media
	if md.HostID == host {
		return cmd, fmt.Errorf("selected resource must be verified on the selected host and cluster")
	}
	storageCmd, err := registeredStorageForHost(tx, md.StorageID, cluster, host)
	if err != nil || storageCmd.Storage == nil {
		return cmd, fmt.Errorf("selected resource must be verified on the selected host and cluster")
	}
	s := storageCmd.Storage
	if s.HostID == host {
		return cmd, nil
	}
	now := time.Now()
	for _, access := range s.MemberAccess {
		if access.RepositoryID == s.ID && access.HostID == host && access.Generation == s.Generation && access.Readable && access.Error == "" && !access.ObservedAt.IsZero() && !access.ObservedAt.After(now) && now.Sub(access.ObservedAt) <= c.cfg.StaleAfter {
			return cmd, nil
		}
	}
	return cmd, fmt.Errorf("selected resource must be verified on the selected host and cluster")
}

// mirrorNetworkProjection refreshes the Controller's disposable network projection from Core.
func (c *Controller) mirrorNetworkProjection(tx *sql.Tx, cluster, host string, network protocol.NetworkRegistration) error {
	// Core durably removed this network: drop the disposable mirror. Nothing recreates it,
	// because adoption only ever mirrors what a host still reports.
	if network.Tombstone {
		_, err := tx.Exec("DELETE FROM managed_resources WHERE id=? AND kind='network-register' AND cluster_id=? AND host_id=?", network.ID, cluster, host)
		return err
	}
	if !nameValid(network.Name) || !networkRegistrationValid(network) || slices.ContainsFunc(network.HostUplinks, func(m protocol.HostUplink) bool { return protocol.ValidateHostUplink(m) != nil }) {
		return fmt.Errorf("invalid network projection")
	}
	network.ClusterID, network.HostID = cluster, host
	if protocol.IsClusterSharedNetwork(network) && network.Generation == 0 {
		network.Generation = 1
	}
	var opID string
	err := tx.QueryRow("SELECT operation_id FROM managed_resources WHERE id=? AND kind='network-register'", network.ID).Scan(&opID)
	if err == nil {
		network.OperationID, network.Status, network.Error = opID, "succeeded", ""
		command, commandErr := json.Marshal(protocol.Command{OperationID: opID, Kind: "network-register", Network: &network})
		if commandErr != nil {
			return fmt.Errorf("network projection encoding failed")
		}
		_, err = tx.Exec("UPDATE managed_resources SET cluster_id=?,host_id=?,name=?,command=? WHERE id=? AND kind='network-register'", cluster, host, network.Name, string(command), network.ID)
		return err
	}
	if err != sql.ErrNoRows {
		return err
	}
	opID = random()
	network.OperationID, network.Status, network.Error = opID, "succeeded", ""
	cmd := protocol.Command{OperationID: opID, Kind: "network-register", Network: &network}
	payload := registrationRequest{RequestID: "adopt-network:" + host + ":" + network.ID, ClusterID: cluster, HostID: host, Name: strings.TrimSpace(network.Name), Kind: network.Kind, Source: network.Source, Uplink: network.Uplink, VLAN: network.VLAN, MTU: network.MTU, Private: network.Private}
	_, err = c.saveResourceStatus(tx, "system", "", payload.RequestID, cluster, host, network.Name, network.ID, "succeeded", cmd, payload)
	return err
}

// mirrorMediaProjection refreshes a mirrored ISO row from Core's live directory scan.
func (c *Controller) mirrorMediaProjection(tx *sql.Tx, cluster, host string, media protocol.Media) error {
	media.ClusterID, media.HostID = cluster, host
	var opID string
	err := tx.QueryRow("SELECT operation_id FROM managed_resources WHERE id=? AND kind='iso-import'", media.ID).Scan(&opID)
	if err != nil {
		return nil
	}
	media.OperationID, media.Status, media.Error, media.URL = opID, "succeeded", "", ""
	command, commandErr := json.Marshal(protocol.Command{OperationID: opID, Kind: "iso-import", Media: &media})
	if commandErr != nil {
		return fmt.Errorf("media projection encoding failed")
	}
	_, err = tx.Exec("UPDATE managed_resources SET cluster_id=?,host_id=?,name=?,command=? WHERE id=? AND kind='iso-import'", cluster, host, media.Name, string(command), media.ID)
	return err
}

type createVMRequest struct {
	RequestID string `json:"request_id"`
	protocol.VMCreateSpec
}

// vmCreateWarnings names the shared cluster resources this Controller's mirror does not
// currently show the selected host able to use. It is advisory and nothing else: Core owns
// placement (see createVM below), refuses again on its own evidence, and may well accept a
// request warned about here once the host reports working access. The warnings exist so an
// operator can tell a request that is merely slow from one aimed at a host whose access to a
// required repository, network or ISO the master last reported as failed or stale.
func (c *Controller) vmCreateWarnings(tx *sql.Tx, spec protocol.VMCreateSpec) []string {
	var out []string
	seen := map[string]bool{}
	warn := func(kind, id string) {
		if id == "" || seen[kind+id] {
			return
		}
		seen[kind+id] = true
		out = append(out, fmt.Sprintf("the cluster master's last report does not show this host's access to %s %s as current; the request may sit dispatched until it does", kind, id))
	}
	for _, disk := range spec.Disks {
		if _, err := c.readyStorageForHost(tx, disk.StorageID, spec.ClusterID, spec.HostID); err != nil {
			warn("storage repository", disk.StorageID)
		}
	}
	for _, nic := range spec.NICs {
		if _, err := c.readyNetworkForHost(tx, nic.NetworkID, spec.ClusterID, spec.HostID); err != nil {
			warn("network", nic.NetworkID)
		}
	}
	for _, media := range []string{spec.MediaID, spec.DriversMediaID} {
		if media == "" {
			continue
		}
		if _, err := c.readyMediaForHost(tx, media, spec.ClusterID, spec.HostID); err != nil {
			warn("ISO", media)
		}
	}
	return out
}

func (c *Controller) createVM(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var v createVMRequest
	if !decode(w, r, &v) {
		return
	}
	if v.ID != "" || !nameValid(v.RequestID) {
		fail(w, 400, "valid name and stable request_id required; the Controller assigns the VM identity")
		return
	}
	if slices.ContainsFunc(v.NICs, func(n protocol.VMNIC) bool { return n.ID != "" }) {
		fail(w, 400, "new network interfaces cannot supply an ID")
		return
	}
	v.Folder = "" // Core chooses the VM's folder
	slices.Sort(v.Tags)
	v.Tags = slices.Compact(v.Tags)
	if v.Disks == nil {
		v.Disks = []protocol.VMDisk{}
	}
	if len(v.Disks) == 0 && v.Boot.MediaBootOrder == 0 {
		v.Boot.MediaBootOrder = 1
	}
	if err := protocol.ValidateVMSpec(v.VMCreateSpec); err != nil {
		fail(w, 400, err.Error())
		return
	}
	if v.CPU.Count > 64 || v.Memory.SizeMiB > 262144 {
		fail(w, 400, "a VM allows at most 64 vCPUs and 262144 MiB of memory")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, v.RequestID, "vm-create", v) {
		return
	}
	if err = c.placementHost(tx, v.ClusterID, v.HostID); err != nil {
		fail(w, 409, err.Error())
		return
	}
	// Core validates resources, capacity, CPU compatibility, identity and admission from
	// its master-owned state. Controller mirrors are presentation only.
	spec := v.VMCreateSpec
	b := random()[:32]
	spec.ID = fmt.Sprintf("%s-%s-4%s-a%s-%s", b[:8], b[8:12], b[13:16], b[17:20], b[20:])
	cmd := protocol.Command{OperationID: random(), Kind: "vm-create", VM: &spec, NormalizeNICs: true}
	warnings := c.vmCreateWarnings(tx, spec)
	op, err := c.saveResource(tx, user, requestCredential(r), v.RequestID, v.ClusterID, v.HostID, v.Name, spec.ID, cmd, v)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the VM task")
		return
	}
	response := resourceResponse(cmd, op)
	if body, ok := response.(map[string]any); ok && len(warnings) > 0 {
		body["warnings"] = warnings
	}
	write(w, 202, response)
}

// refreshVM makes the Controller's mirror of a VM it already holds match the definition its
// host reports as current, so an edit's result is the host's word and a Controller that missed
// it converges on the next report. The row's payload keeps the original request for replay.
func (c *Controller) refreshVM(tx *sql.Tx, cluster, host string, reported protocol.VMCreateSpec) (bool, error) {
	if protocol.ValidateVMSpec(reported) != nil {
		return false, nil
	}
	var raw string
	err := tx.QueryRow("SELECT r.command FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='vm-create' AND r.id=? AND r.host_id=? AND o.status='succeeded'", reported.ID, host).Scan(&raw)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var cmd protocol.Command
	if json.Unmarshal([]byte(raw), &cmd) != nil || cmd.VM == nil {
		return false, nil
	}
	next := reported
	next.ClusterID, next.HostID, next.StartAfterCreate = cluster, host, false
	held := *cmd.VM
	held.StartAfterCreate = false
	a, _ := json.Marshal(held)
	b, _ := json.Marshal(next)
	if string(a) == string(b) {
		return false, nil
	}
	cmd.VM = &next
	command, err := json.Marshal(cmd)
	if err != nil {
		return false, err
	}
	_, err = tx.Exec("UPDATE managed_resources SET cluster_id=?,host_id=?,command=?,name=? WHERE id=? AND kind='vm-create'", cluster, host, string(command), next.Name, next.ID)
	return err == nil, err
}

type updateVMRequest struct {
	RequestID        string `json:"request_id"`
	ExpectedRevision *int   `json:"expected_revision,omitempty"`
	protocol.VMCreateSpec
}

// vmDefinition returns the mirrored current definition of a successfully created guest VM.
func vmDefinition(tx *sql.Tx, id string) (protocol.VMCreateSpec, error) {
	var raw string
	var cmd protocol.Command
	err := tx.QueryRow("SELECT r.command FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='vm-create' AND r.id=? AND o.status='succeeded'", id).Scan(&raw)
	if err != nil {
		return protocol.VMCreateSpec{}, err
	}
	if json.Unmarshal([]byte(raw), &cmd) != nil || cmd.VM == nil {
		return protocol.VMCreateSpec{}, fmt.Errorf("VM definition invalid")
	}
	return *cmd.VM, nil
}

// updateVM queues one revision of a VM's definition for its assigned host. It validates the
// shape the way creation does, refuses what no edit may change and what the observed state
// cannot take (so the operator hears it before a task is queued), and freezes every automatic
// MAC into the definition so interfaces keep their identity across later edits. Name and MAC
// uniqueness against other VMs and dedicated-memory admission are the host's, as for creation;
// Core's own observation of the guest remains the authority on what applies live.
func (c *Controller) updateVM(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var v updateVMRequest
	if !decode(w, r, &v) {
		return
	}
	id := r.PathValue("id")
	if (v.ID != "" && v.ID != id) || !nameValid(v.RequestID) {
		fail(w, 400, "valid name and stable request_id required; id must match the path or be omitted")
		return
	}
	if v.StartAfterCreate {
		fail(w, 400, "start_after_create applies to creation only; use the power controls")
		return
	}
	v.Folder = "" // the host keeps the VM's folder
	slices.Sort(v.Tags)
	v.Tags = slices.Compact(v.Tags)
	if v.Disks == nil {
		v.Disks = []protocol.VMDisk{}
	}
	if len(v.Disks) == 0 && v.Boot.MediaBootOrder == 0 {
		v.Boot.MediaBootOrder = 1
	}
	if err := protocol.ValidateVMSpec(v.VMCreateSpec); err != nil {
		fail(w, 400, err.Error())
		return
	}
	if v.CPU.Count > 64 || v.Memory.SizeMiB > 262144 {
		fail(w, 400, "a VM allows at most 64 vCPUs and 262144 MiB of memory")
		return
	}
	payload := v
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, v.RequestID, "vm-update", payload) {
		return
	}
	var appliance int
	if tx.QueryRow("SELECT count(*) FROM appliances WHERE id=?", id).Scan(&appliance) == nil && appliance > 0 {
		fail(w, 409, "the Controller appliance is managed from its host's local page, not edited here")
		return
	}
	if v.ExpectedRevision != nil && *v.ExpectedRevision < 0 {
		fail(w, 400, "expected_revision must be non-negative")
		return
	}
	cur, err := vmDefinition(tx, id)
	if err != nil {
		c.failMissingVM(w, id)
		return
	}
	if v.ExpectedRevision != nil && cur.Revision != *v.ExpectedRevision {
		fail(w, 409, "the VM definition changed; reload and try again")
		return
	}
	if v.ClusterID != cur.ClusterID || v.HostID != cur.HostID {
		fail(w, 400, "editing does not move a VM to another cluster or host")
		return
	}
	spec := v.VMCreateSpec
	spec.ID, spec.Revision, spec.Folder = id, cur.Revision+1, cur.Folder
	// Compare as Core will apply it, but forward the request as sent: Core compares a retried
	// request with the one it already ran.
	settled := spec
	protocol.KeepUnsentSettings(&cur, &settled)
	if err := protocol.ValidateVMSpec(settled); err != nil {
		fail(w, 400, err.Error())
		return
	}
	stops, err := protocol.NeedsStop(cur, settled)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if err = c.placementHost(tx, cur.ClusterID, cur.HostID); err != nil {
		fail(w, 409, err.Error())
		return
	}
	var pending int
	if err = tx.QueryRow("SELECT count(*) FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.cluster_id=? AND r.kind IN ('vm-update','vm-power','vm-media','vm-delete','vm-disk-detach','vm-disk-migrate','vm-disk-attach') AND r.name=? AND o.status IN ('queued','dispatched')", cur.ClusterID, id).Scan(&pending); err != nil {
		fail(w, 500, "pending request lookup failed")
		return
	}
	if pending > 0 {
		fail(w, 409, "a change, power or media request for this VM is still pending; wait for its task")
		return
	}
	var revoked bool
	var inventory sql.NullString
	if tx.QueryRow("SELECT revoked,inventory FROM hosts WHERE id=?", cur.HostID).Scan(&revoked, &inventory) == nil {
		state, _, _, _ := c.observeVM(cur.HostID, id, revoked, inventory)
		if state == "running" && len(stops) > 0 {
			names := make([]string, len(stops))
			for i, s := range stops {
				names[i] = string(s)
			}
			fail(w, 409, "stop the VM first to change "+strings.Join(names, ", "))
			return
		}
	}
	normalizeNICs := !protocol.USBOnlyUpdate(cur, settled) && (!protocol.VMNICClaimsEqual(cur, spec) || slices.ContainsFunc(cur.NICs, func(nic protocol.VMNIC) bool { return nic.ID == "" }))
	cmd := protocol.Command{OperationID: random(), Kind: "vm-update", VM: &spec, NormalizeNICs: normalizeNICs}
	op, err := c.saveResource(tx, user, requestCredential(r), v.RequestID, cur.ClusterID, cur.HostID, id, random(), cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the VM task")
		return
	}
	write(w, 202, resourceResponse(cmd, op))
}
