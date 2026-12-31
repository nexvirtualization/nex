// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Hosts update themselves: the host's engine fetches and verifies the release,
// writes the inactive slot, arms the boot entry and rolls back on a failed boot, all from its own
// durable record (/var/lib/nex/image/state.json). The Controller asks for one action at a time and
// shows what the host reports in Inventory.image; it stores no update state of its own and holds no
// operation open (a Controller that disappears mid-update changes nothing on the host).

// imageUpdateAPIRequest is the body of POST /api/v1/hosts/{id}/updates/{action}.
type imageUpdateAPIRequest struct {
	RequestID  string `json:"request_id"`
	Scope      string `json:"scope,omitempty"` // apply: "controller"
	Sequence   int    `json:"sequence,omitempty"`
	Activate   string `json:"activate,omitempty"`
	RunningVMs string `json:"running_vms,omitempty"`
	Channel    string `json:"channel,omitempty"`   // settings (required), import, fetch
	BaseURL    string `json:"base_url,omitempty"`  // settings
	Media      string `json:"media,omitempty"`     // import (required), fetch
	Component  string `json:"component,omitempty"` // fetch (required)
}

type imageUpdatePayload struct {
	HostID string `json:"host_id"`
	Action string `json:"action"`
	imageUpdateAPIRequest
}

// imageUpdateView is GET /api/v1/hosts/{id}/updates: the host's own report, unchanged. Mode is "appliance"
// on GET /api/v1/controller/updates only.
type imageUpdateView struct {
	Mode       string                `json:"mode,omitempty"`
	HostID     string                `json:"host_id"`
	Connection string                `json:"connection"`
	Supported  bool                  `json:"supported"`
	Image      *protocol.ImageStatus `json:"image,omitempty"`
}

// hostImageUpdates implements GET /api/v1/hosts/{id}/updates. A Core without a running update
// engine does not offer image-update-v1: that is "unsupported", not an error.
func (c *Controller) hostImageUpdates(w http.ResponseWriter, r *http.Request, user, csrf string) {
	id := r.PathValue("id")
	if !nameValid(id) {
		fail(w, http.StatusBadRequest, "host is required")
		return
	}
	c.writeImageUpdateView(w, id, "")
}

func (c *Controller) writeImageUpdateView(w http.ResponseWriter, id, mode string) {
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	row, err := c.loadHostRow(tx, id)
	if err != nil {
		fail(w, http.StatusNotFound, "host not found")
		return
	}
	write(w, http.StatusOK, imageUpdateView{
		Mode:       mode,
		HostID:     id,
		Connection: row.connection,
		Supported:  slices.Contains(row.capabilities, protocol.ImageUpdateCapability),
		Image:      row.inventory.Image,
	})
}

// relayImageUpdate implements POST /api/v1/hosts/{id}/updates/{action} for check, apply, activate,
// rollback, cancel and the host-scoped settings, media, import and fetch. It queues one command to the host and returns the task; the host's engine
// refuses with its own stable code, which arrives as the failed task's error.
func (c *Controller) relayImageUpdate(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body imageUpdateAPIRequest
	if !decode(w, r, &body) {
		return
	}
	c.relayImageUpdateTo(w, user, requestCredential(r), r.PathValue("id"), r.PathValue("action"), body)
}

// controllerHost is the host that runs this Controller's appliance: the one non-revoked host whose
// deploy journal the Controller adopted an appliance from. When two hosts report one the Controller cannot
// tell which is itself, so the operator names it; it never guesses.
func (c *Controller) controllerHost(w http.ResponseWriter, requested string, allowUnavailable bool) (string, bool) {
	rows, err := c.db.Query("SELECT DISTINCT a.host_id FROM appliances a JOIN active_cluster_hosts h ON h.id=a.host_id AND h.cluster_id=a.cluster_id WHERE h.revoked=0 ORDER BY a.host_id")
	if err != nil {
		fail(w, http.StatusInternalServerError, "appliance lookup failed")
		return "", false
	}
	defer rows.Close()
	var hosts []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			fail(w, http.StatusInternalServerError, "the Controller's saved data is unreadable")
			return "", false
		}
		hosts = append(hosts, id)
	}
	if err := rows.Err(); err != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not read its saved data")
		return "", false
	}
	switch {
	case requested != "" && slices.Contains(hosts, requested):
		return requested, true
	case requested == "" && len(hosts) == 0 && allowUnavailable:
		write(w, http.StatusOK, map[string]string{"mode": "unavailable"})
	case requested != "" || len(hosts) == 0:
		fail(w, http.StatusNotFound, "no enrolled host is known to run the Controller appliance")
	case len(hosts) > 1:
		fail(w, http.StatusConflict, "more than one host reports a Controller appliance; name the host that runs this Controller with host_id")
	default:
		return hosts[0], true
	}
	return "", false
}

// controllerImageUpdates implements GET /api/v1/controller/updates: the update record of the host that
// runs the Controller appliance, as that host reported it, or the bundle status of a Controller installed
// from the bundle.
func (c *Controller) controllerImageUpdates(w http.ResponseWriter, r *http.Request, user, csrf string) {
	if c.cfg.Bundle != nil {
		c.bundleUpdates(w)
		return
	}
	requested := r.URL.Query().Get("host_id")
	if requested != "" && !nameValid(requested) {
		fail(w, http.StatusBadRequest, "host_id is invalid")
		return
	}
	if host, ok := c.controllerHost(w, requested, true); ok {
		c.writeImageUpdateView(w, host, "appliance")
	}
}

// relayControllerUpdate implements POST /api/v1/controller/updates/{action}: it asks the host that runs the
// Controller appliance to check for a release, or to replace the appliance's system image (apply, scope
// controller, stage_only). The host runs the journaled swap and restores the previous image if the new one is
// not ready; this Controller restarts into it, so nothing here waits for the end.
func (c *Controller) relayControllerUpdate(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID string `json:"request_id"`
		HostID    string `json:"host_id"`
	}
	action := r.PathValue("action")
	if !decode(w, r, &body) {
		return
	}
	if c.cfg.Bundle != nil && (action == "check" || action == "apply") {
		c.bundleUpdateRequest(w, user, requestCredential(r), action, body.RequestID, body.HostID)
		return
	}
	if action != "check" && action != "apply" || body.HostID != "" && !nameValid(body.HostID) {
		fail(w, http.StatusBadRequest, "the action is check or apply and host_id, when given, must be valid")
		return
	}
	host, ok := c.controllerHost(w, body.HostID, false)
	if !ok {
		return
	}
	request := imageUpdateAPIRequest{RequestID: body.RequestID}
	if action == "apply" {
		request.Scope = "controller"
	}
	c.relayImageUpdateTo(w, user, requestCredential(r), host, action, request)
}

func (c *Controller) relayImageUpdateTo(w http.ResponseWriter, user, credential, host, action string, body imageUpdateAPIRequest) {
	if !nameValid(host) || !nameValid(body.RequestID) {
		fail(w, http.StatusBadRequest, "host and a stable request_id are required")
		return
	}
	opID := random()
	request := protocol.ImageUpdateRequest{HostID: host, Action: action, RequestID: body.RequestID, Scope: body.Scope, Sequence: body.Sequence, Activate: body.Activate, RunningVMs: body.RunningVMs,
		Channel: body.Channel, BaseURL: body.BaseURL, Media: body.Media, Component: body.Component}
	if err := request.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	payload := imageUpdatePayload{HostID: host, Action: action, imageUpdateAPIRequest: body}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, protocol.ImageUpdateCommandKind, payload) {
		return
	}
	row, err := c.loadHostRow(tx, host)
	if err != nil {
		fail(w, http.StatusNotFound, "host not found")
		return
	}
	// Core refuses again on its own record; these are only the refusals the Controller can see.
	if row.revoked {
		fail(w, http.StatusConflict, "this host is revoked")
		return
	}
	if !slices.Contains(row.capabilities, protocol.ImageUpdateCapability) {
		fail(w, http.StatusConflict, "this host cannot update its image")
		return
	}
	if row.connection != "fresh" {
		fail(w, http.StatusConflict, "the host must be online and reporting before an update action is sent")
		return
	}
	cmd := protocol.Command{OperationID: opID, Kind: protocol.ImageUpdateCommandKind, ImageUpdate: &request}
	op, err := c.saveResource(tx, user, credential, body.RequestID, row.clusterID, host, action, protocol.ImageUpdateCommandKind+":"+host+":"+opID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the update request")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}
