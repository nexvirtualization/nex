// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func (c *Controller) previewRestore(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster := r.PathValue("id")
	var body protocol.RestorePreviewRequest
	if !decode(w, r, &body) {
		return
	}
	body.NewVMName = strings.TrimSpace(body.NewVMName)
	if !nameValid(cluster) || body.Valid() != nil || (body.OriginalVMID == "" && body.NewVMID == "") {
		fail(w, 400, "Check the restore request, host, backup and network choices.")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	if err = c.managedHost(tx, cluster, body.HostID); err != nil {
		tx.Rollback()
		fail(w, 409, err.Error())
		return
	}
	held, err := restoreHeldVMID(tx, cluster, body.NewVMID)
	if err != nil {
		tx.Rollback()
		fail(w, 500, "the Controller could not check the VM ID")
		return
	}
	grants, err := restorePolicyGrantsTx(tx, user, cluster)
	tx.Rollback()
	if err != nil {
		fail(w, 500, "access lookup failed")
		return
	}
	result, ok := c.relayClusterRequest(w, r, protocol.ClusterRequest{
		RequestID: random(), ClusterID: cluster, HostID: body.HostID, Action: protocol.RestorePreviewAction,
		RestorePreview: &protocol.RestorePreviewQuery{Request: body, HeldVMID: held, PolicyGrants: grants, ControllerIDChecked: true},
	})
	if !ok {
		return
	}
	if result.Status != "succeeded" {
		fail(w, 409, result.Error)
		return
	}
	write(w, 200, result.RestorePreview)
}
