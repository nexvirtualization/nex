// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// setClusterTagColour asks the cluster master to set or clear one tag's colour; an empty colour clears it.
func (c *Controller) setClusterTagColour(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID string  `json:"request_id"`
		Colour    *string `json:"colour"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !nameValid(body.RequestID) || body.Colour == nil {
		fail(w, 400, "a stable request_id and a colour (empty to clear) are required")
		return
	}
	request := protocol.ClusterTagColourRequest{ClusterID: r.PathValue("id"), Tag: r.PathValue("tag"), Colour: *body.Colour}
	if err := request.Valid(); err != nil {
		fail(w, 400, err.Error())
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "cluster-tag-colour", request, request.ClusterID) {
		return
	}
	master, status, err := c.freshClusterMaster(tx, request.ClusterID, "colour tags")
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	id := random()
	cmd := protocol.Command{OperationID: id, Kind: "cluster-tag-colour", ClusterTagColour: &request}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, request.ClusterID, master, request.ClusterID, "cluster-tag-colour:"+id, cmd, request)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the tag colour")
		return
	}
	write(w, 202, op)
}
