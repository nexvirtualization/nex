// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type bondNetworkTransportAPIRequest struct {
	RequestID        string                    `json:"request_id"`
	ClusterID        string                    `json:"cluster_id"`
	ExpectedRevision uint64                    `json:"expected_revision"`
	Bindings         []protocol.PrivateBinding `json:"bindings"`
}

type bondNetworkCancelAPIRequest struct {
	RequestID        string `json:"request_id"`
	ClusterID        string `json:"cluster_id"`
	ExpectedRevision uint64 `json:"expected_revision"`
}

func (c *Controller) cancelBondNetwork(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body bondNetworkCancelAPIRequest
	if !decode(w, r, &body) {
		return
	}
	id := r.PathValue("parent_operation_id")
	request := protocol.BondNetworkCancelRequest{OperationID: body.RequestID, ParentOperationID: id, ClusterID: body.ClusterID, ExpectedRevision: body.ExpectedRevision}
	if !nameValid(body.RequestID) || request.Valid() != nil {
		fail(w, http.StatusBadRequest, "parent identity, revision and stable request required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "bond-network-cancel", body, body.ClusterID, id) {
		return
	}
	master, _, err := clusterMasterOf(tx, body.ClusterID)
	if err != nil || c.managedHost(tx, body.ClusterID, master) != nil {
		fail(w, http.StatusConflict, "current cluster master unavailable")
		return
	}
	inventory, err := hostInventory(tx, master)
	valid := false
	if err == nil && inventory.Managed != nil {
		for _, parent := range inventory.Managed.BondNetworkOperations {
			valid = valid || parent.OperationID == id && parent.ClusterID == body.ClusterID && parent.Status == "needs_attention" && parent.Revision == body.ExpectedRevision
		}
	}
	if !valid {
		fail(w, http.StatusConflict, "Core has no active bond and network parent at this revision; refresh its report")
		return
	}
	opID := random()
	request.OperationID = opID
	command := protocol.Command{OperationID: opID, Kind: "bond-network-cancel", BondNetworkCancel: &request}
	operation, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, body.ClusterID, master, "Cancel network creation", "bond-network-cancel-"+opID, command, body)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the network cancellation")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(command, operation))
}

func (c *Controller) registerBondNetwork(w http.ResponseWriter, user, credential string, body registrationRequest) {
	if body.Bond == nil || body.Path != "" || body.Source != "" || body.Uplink != "" || body.Kind != "vlan" && body.Kind != "private" || body.Kind == "vlan" && body.Private != nil || body.Kind == "private" && (body.Private == nil || body.Private.VNI != 0 || body.VLAN != 0 || body.MTU != 0) {
		fail(w, http.StatusBadRequest, "inline bond requires an unallocated VLAN or private network")
		return
	}
	bond := *body.Bond
	if bond.ClusterID != "" && bond.ClusterID != body.ClusterID {
		fail(w, http.StatusBadRequest, "bond belongs to another cluster")
		return
	}
	bond.ClusterID = body.ClusterID
	if !nameValid(body.RequestID) || !nameValid(body.Name) || protocol.ValidateBondCreateIntent(bond) != nil {
		fail(w, http.StatusBadRequest, "network name, stable request and unallocated bond member bindings required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "bond-network-create", body, body.ClusterID) {
		return
	}
	master, _, err := clusterMasterOf(tx, body.ClusterID)
	if err != nil || c.managedHost(tx, body.ClusterID, body.HostID) != nil {
		fail(w, http.StatusConflict, "cluster master or selected host unavailable")
		return
	}
	selected := make([]string, 0, len(bond.Bindings))
	masterBound := false
	for _, binding := range bond.Bindings {
		selected = append(selected, binding.HostID)
		masterBound = masterBound || binding.HostID == master
	}
	if !masterBound {
		fail(w, http.StatusBadRequest, "select bond members on the cluster master")
		return
	}
	network := protocol.NetworkRegistration{ClusterID: body.ClusterID, HostID: master, Name: body.Name, Kind: body.Kind, VLAN: body.VLAN, MTU: body.MTU, Private: body.Private}
	if network.Private != nil {
		settings := *network.Private
		if settings.MTU == 0 {
			settings.MTU = 1450
		}
		network.Private = &settings
	}
	opID := random()
	parent := protocol.BondNetworkRequest{OperationID: opID, ClusterID: body.ClusterID, HostID: master, Bond: bond, Network: network}
	if err := parent.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := c.networkHostsManaged(tx, body.ClusterID, master, selected); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	command := protocol.Command{OperationID: opID, Kind: "bond-network-create", BondNetwork: &parent}
	operation, err := c.saveResource(tx, user, credential, body.RequestID, body.ClusterID, master, body.Name, "bond-network-"+opID, command, body)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the network request")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(command, operation))
}

func (c *Controller) resumeBondNetworkTransport(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body bondNetworkTransportAPIRequest
	if !decode(w, r, &body) {
		return
	}
	id := r.PathValue("parent_operation_id")
	resume := protocol.BondNetworkResumeRequest{OperationID: body.RequestID, ParentOperationID: id, ClusterID: body.ClusterID, ExpectedRevision: body.ExpectedRevision, Bindings: body.Bindings}
	if !nameValid(body.RequestID) || resume.Valid() != nil {
		fail(w, http.StatusBadRequest, "parent identity, revision and explicit bond transport bindings required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "bond-network-resume", body, body.ClusterID, id) {
		return
	}
	master, _, err := clusterMasterOf(tx, body.ClusterID)
	if err != nil {
		fail(w, http.StatusConflict, "cluster master unavailable")
		return
	}
	selected := make([]string, 0, len(body.Bindings))
	for _, binding := range body.Bindings {
		selected = append(selected, binding.HostID)
	}
	if err := c.networkHostsManaged(tx, body.ClusterID, master, selected); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	inventory, err := hostInventory(tx, master)
	valid := false
	if err == nil && inventory.Managed != nil {
		for _, parent := range inventory.Managed.BondNetworkOperations {
			valid = valid || parent.OperationID == id && parent.ClusterID == body.ClusterID && parent.Stage == "waiting-for-transport-address" && parent.Revision == body.ExpectedRevision
		}
	}
	if !valid {
		fail(w, http.StatusConflict, "Core is not waiting for transport addresses at this revision; refresh its report")
		return
	}
	opID := random()
	resume.OperationID = opID
	command := protocol.Command{OperationID: opID, Kind: "bond-network-resume", BondNetworkResume: &resume}
	operation, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, body.ClusterID, master, "Configure private transport", "bond-network-resume-"+opID, command, body)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "transport request storage failed")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(command, operation))
}
