// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type bondLifecycleAPIRequest struct {
	RequestID          string                 `json:"request_id"`
	ClusterID          string                 `json:"cluster_id"`
	ExpectedGeneration uint64                 `json:"expected_generation"`
	Name               string                 `json:"name,omitempty"`
	Mode               string                 `json:"mode,omitempty"`
	Bindings           []protocol.BondBinding `json:"bindings,omitempty"`
}

func (c *Controller) bondLifecycle(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body bondLifecycleAPIRequest
	if !decode(w, r, &body) {
		return
	}
	id := r.PathValue("id")
	remove := r.Method == http.MethodDelete
	action, kind := "update", "bond-update"
	if remove {
		action, kind = "remove", "bond-remove"
	}
	if !nameValid(body.RequestID) || !nameValid(id) || body.ClusterID == "" || body.ExpectedGeneration == 0 || body.ExpectedGeneration == ^uint64(0) {
		fail(w, http.StatusBadRequest, "request, cluster, bond and expected generation required")
		return
	}
	if remove {
		if body.Name != "" || body.Mode != "" || len(body.Bindings) != 0 {
			fail(w, http.StatusBadRequest, "bond removal takes only its identity and expected generation")
			return
		}
	} else if protocol.ValidateBondCreateIntent(protocol.Bond{ClusterID: body.ClusterID, Name: body.Name, Mode: body.Mode, Bindings: body.Bindings}) != nil {
		fail(w, http.StatusBadRequest, "bond name, mode and unallocated host member bindings required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, kind, body, body.ClusterID, id) {
		return
	}
	master, _, err := clusterMasterOf(tx, body.ClusterID)
	if err != nil {
		fail(w, http.StatusConflict, "cluster master unavailable")
		return
	}
	selected := []string{}
	for _, binding := range body.Bindings {
		selected = append(selected, binding.HostID)
	}
	if err := c.networkHostsManaged(tx, body.ClusterID, master, selected); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	current, err := reportedBond(tx, master, id)
	if err != nil || current.Tombstone || current.Bond.ClusterID != body.ClusterID || current.Bond.Generation != body.ExpectedGeneration {
		fail(w, http.StatusConflict, "bond generation is unavailable or changed; refresh Core inventory")
		return
	}
	opID := random()
	request := protocol.BondRequest{OperationID: opID, HostID: master, Action: action, ExpectedGeneration: body.ExpectedGeneration, Bond: protocol.Bond{ID: id, ClusterID: body.ClusterID, Name: body.Name, Mode: body.Mode, Bindings: body.Bindings}}
	command := protocol.Command{OperationID: opID, Kind: kind, Bond: &request}
	operation, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, body.ClusterID, master, current.Bond.Name, "bond-operation-"+opID, command, body)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the bond request")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(command, operation))
}

func reportedBond(tx *sql.Tx, master, id string) (protocol.BondRegistration, error) {
	inventory, err := hostInventory(tx, master)
	if err == nil && inventory.Managed != nil {
		for _, bond := range inventory.Managed.Bonds {
			if bond.Bond.ID == id && bond.Bond.Valid() == nil {
				return bond, nil
			}
		}
	}
	return protocol.BondRegistration{}, sql.ErrNoRows
}

type bondCreateAPIRequest struct {
	RequestID string                 `json:"request_id"`
	ClusterID string                 `json:"cluster_id"`
	Name      string                 `json:"name"`
	Mode      string                 `json:"mode"`
	Bindings  []protocol.BondBinding `json:"bindings"`
}

func (c *Controller) bonds(w http.ResponseWriter, r *http.Request, user, csrf string) {
	if r.Method == http.MethodGet {
		c.listBonds(w)
		return
	}
	var body bondCreateAPIRequest
	if !decode(w, r, &body) {
		return
	}
	desired := protocol.Bond{ClusterID: body.ClusterID, Name: body.Name, Mode: body.Mode, Bindings: body.Bindings}
	if !nameValid(body.RequestID) || protocol.ValidateBondCreateIntent(desired) != nil {
		fail(w, http.StatusBadRequest, "bond name, mode, host bindings and distinct permanent member identities required; Core allocates bond identities")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "bond-create", body, body.ClusterID) {
		return
	}
	master, _, err := clusterMasterOf(tx, body.ClusterID)
	if err != nil {
		fail(w, http.StatusConflict, "cluster master is unavailable")
		return
	}
	hosts := make([]string, 0, len(body.Bindings))
	for _, binding := range body.Bindings {
		hosts = append(hosts, binding.HostID)
	}
	if err := c.networkHostsManaged(tx, body.ClusterID, master, hosts); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	opID := random()
	request := protocol.BondRequest{OperationID: opID, HostID: master, Action: "create", Bond: desired}
	command := protocol.Command{OperationID: opID, Kind: "bond-create", Bond: &request}
	operation, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, body.ClusterID, master, body.Name, "pending-bond-"+opID, command, body)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the bond request")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(command, operation))
}

// Bond desired state and outcomes come from the current master's complete Core report.
// The pending rows below are request/replay history, never a second bond registry.
func (c *Controller) listBonds(w http.ResponseWriter) {
	rows, err := c.db.Query("SELECT h.id,h.cluster_id,h.inventory FROM active_cluster_hosts h JOIN clusters c ON c.id=h.cluster_id AND c.master_host_id=h.id")
	if err != nil {
		fail(w, http.StatusInternalServerError, "bond inventory unavailable")
		return
	}
	out := []protocol.BondRegistration{}
	seen := map[string]bool{}
	for rows.Next() {
		var host, cluster, raw string
		if rows.Scan(&host, &cluster, &raw) != nil {
			rows.Close()
			fail(w, http.StatusInternalServerError, "bond inventory unavailable")
			return
		}
		var inventory protocol.Inventory
		if json.Unmarshal([]byte(raw), &inventory) != nil || inventory.Managed == nil {
			continue
		}
		for _, bond := range inventory.Managed.Bonds {
			if bond.Bond.ClusterID != cluster || bond.Bond.Valid() != nil || bond.Tombstone && bond.Status == "succeeded" {
				continue
			}
			out = append(out, bond)
			seen[bond.OperationID] = true
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		fail(w, http.StatusInternalServerError, "bond inventory unavailable")
		return
	}
	rows, err = c.db.Query("SELECT r.command,o.status,o.error FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='bond-create' AND o.status!='succeeded' ORDER BY r.name,r.id")
	if err != nil {
		fail(w, http.StatusInternalServerError, "bond request history unavailable")
		return
	}
	defer rows.Close()
	for rows.Next() {
		var raw, status, reason string
		var command protocol.Command
		if rows.Scan(&raw, &status, &reason) != nil || json.Unmarshal([]byte(raw), &command) != nil || command.Bond == nil {
			fail(w, http.StatusInternalServerError, "bond request history unavailable")
			return
		}
		if !seen[command.OperationID] {
			out = append(out, protocol.BondRegistration{Bond: command.Bond.Bond, OperationID: command.OperationID, Status: status, Error: reason})
		}
	}
	if rows.Err() != nil {
		fail(w, http.StatusInternalServerError, "bond request history unavailable")
		return
	}
	write(w, http.StatusOK, out)
}
