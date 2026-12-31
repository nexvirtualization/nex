// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Applications are the cluster master's (ClusterMembership.Apps). The Controller relays each
// change to the master as one durable command, relays each question as one report round trip,
// and shows the master's last report. It keeps no copy: a fresh Controller shows the same
// applications from the master's next report.

func init() {
	for action, subject := range map[string]string{
		protocol.AppsRequestCatalogue:     "the catalogue",
		protocol.AppsRequestDescribe:      "the application form",
		protocol.AppsRequestAsset:         "the screenshot",
		protocol.AppsRequestLogs:          "the application logs",
		protocol.AppsRequestBackupFolders: "the application's backup folders",
		protocol.AppsRequestBackupPoint:   "the recovery point",
	} {
		clusterRequestCopyByAction[action] = clusterRequestCopy{
			abandoned: "the client disconnected before the cluster master answered with " + subject + "; retry",
			deadline:  "the cluster master did not answer with " + subject + " before the deadline; retry",
		}
	}
}

func init() {
	clusterRequestCopyByAction[protocol.AppsRequestFiles] = clusterRequestCopy{abandoned: "application file outcome unknown after disconnect; inspect the folder before retrying", deadline: "application file outcome unknown after timeout; inspect the folder before retrying"}
}

// optionalCatalogueDigest leaves an omitted field empty and rejects an explicit null or empty string.
type optionalCatalogueDigest string

func (d *optionalCatalogueDigest) UnmarshalJSON(raw []byte) error {
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	if value == "" {
		return errors.New("catalogue_digest must be a nonempty string")
	}
	*d = optionalCatalogueDigest(value)
	return nil
}

// appsHardwareMissing answers 409 when the settings pass hardware through and the master's
// application runtime cannot.
func appsHardwareMissing(w http.ResponseWriter, tx *sql.Tx, master string, s *protocol.AppSettings) bool {
	if s != nil && len(s.Hardware) > 0 && !hostSupportsCapability(tx, master, protocol.AppHardwareCapability) {
		fail(w, http.StatusConflict, "the cluster master cannot pass hardware through to applications yet; check its application runtime")
		return true
	}
	return false
}

// clusterAppsView is GET /api/v1/clusters/{id}/apps: the master's last applications report.
type clusterAppsView struct {
	ClusterID  string `json:"cluster_id"`
	Connection string `json:"connection"`
	// Stale is true when the master's report is not current; the report shown is its last one.
	Stale      bool   `json:"stale"`
	ObservedAt string `json:"observed_at,omitempty"`
	protocol.AppsReport
}

// clusterApps serves GET /api/v1/clusters/{id}/apps.
func (c *Controller) clusterApps(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster := r.PathValue("id")
	tx, err := c.readDB.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	master, status, err := clusterMasterOf(tx, cluster)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	view := clusterAppsView{ClusterID: cluster, Connection: "unknown"}
	reported := false
	if row, err := c.loadHostRow(tx, master); err == nil {
		view.Connection, view.ObservedAt = row.connection, hostSeenAt(row.seen)
		if m := row.inventory.Managed; m != nil && m.Apps != nil {
			view.AppsReport, reported = *m.Apps, true
		}
	}
	view.Stale = view.Connection != "fresh"
	if !reported {
		view.Detail = "The cluster master has not reported its applications yet."
	}
	if view.Hosts == nil {
		view.Hosts = []protocol.AppsHostStatus{}
	}
	if view.Applications == nil {
		view.Applications = []protocol.AppStatus{}
	}
	write(w, http.StatusOK, view)
}

// appsPayload is the replay record of an applications request: its digest, so the journal
// row holds no second copy of the settings.
type appsPayload struct {
	ClusterID string `json:"cluster_id"`
	Digest    string `json:"digest"`
	// AppName is what the application was called when asked, so its tasks keep naming it once it is removed.
	AppName string `json:"app_name,omitempty"`
}

// queueApps journals one applications command to the cluster's fresh master. name is what
// the command is about in the audit history: the application, the host or the cluster.
// confirm, when set, checks the request against the master's report before anything is queued.
func (c *Controller) queueApps(w http.ResponseWriter, user, credential, requestID, kind, name string, request protocol.AppsCommand, confirm func(protocol.AppsReport) (int, string)) {
	if !nameValid(requestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	if err := request.Valid(kind); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	raw, _ := json.Marshal(request)
	payload := appsPayload{ClusterID: request.ClusterID, Digest: digest(kind + "\n" + string(raw))}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	// A retry carries the name first recorded, so a rename in between is not another request.
	var stored string
	if tx.QueryRow("SELECT payload FROM managed_resources WHERE request_id=?", requestID).Scan(&stored) == nil {
		var prior appsPayload
		json.Unmarshal([]byte(stored), &prior)
		payload.AppName = prior.AppName
	}
	if c.replayResource(w, tx, requestID, kind, payload, request.ClusterID) {
		return
	}
	master, status, err := c.freshClusterMaster(tx, request.ClusterID, "change applications")
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	if appsHardwareMissing(w, tx, master, request.Settings) {
		return
	}
	if confirm != nil || request.AppID != "" || kind == protocol.AppsSwarmNetworkRemoveKind {
		inv, err := hostInventory(tx, master)
		if err != nil {
			fail(w, http.StatusInternalServerError, "inventory unavailable")
			return
		}
		var report protocol.AppsReport
		if inv.Managed != nil && inv.Managed.Apps != nil {
			report = *inv.Managed.Apps
		}
		if confirm != nil {
			if status, refusal := confirm(report); refusal != "" {
				fail(w, status, refusal)
				return
			}
		}
		if app, ok := reportedApp(report, request.AppID); ok {
			payload.AppName = app.Settings.Name
		}
		if kind == protocol.AppsSwarmNetworkRemoveKind {
			if i := slices.IndexFunc(report.SwarmNetworks, func(n protocol.AppSwarmNetworkStatus) bool { return n.ID == request.SwarmNetworkID }); i >= 0 && report.SwarmNetworks[i].Name != "" {
				name = report.SwarmNetworks[i].Name
			}
		}
	}
	id := random()
	if kind == protocol.AppInstallKind && request.CatalogueDigest != "" {
		request.Source.Kind = protocol.AppSourceCatalogueExact
	}
	cmd := protocol.Command{OperationID: id, Kind: kind, Apps: &request}
	op, err := c.saveResource(tx, user, credential, requestID, request.ClusterID, master, name, kind+":"+id, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the applications request")
		return
	}
	write(w, http.StatusAccepted, op)
}

// reportedApp finds an application the master reports, installed or removed with its data kept.
func reportedApp(report protocol.AppsReport, id string) (protocol.Application, bool) {
	if i := slices.IndexFunc(report.Applications, func(a protocol.AppStatus) bool { return a.Application.ID == id }); i >= 0 {
		return report.Applications[i].Application, true
	}
	if i := slices.IndexFunc(report.Kept, func(k protocol.AppKept) bool { return k.Application.ID == id }); i >= 0 {
		return report.Kept[i].Application, true
	}
	return protocol.Application{}, false
}

// setAppsHost relays PUT /api/v1/clusters/{id}/apps/hosts/{host_id}.
func (c *Controller) setAppsHost(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID          string `json:"request_id"`
		Enabled            bool   `json:"enabled"`
		ExpectedGeneration uint64 `json:"expected_generation"`
	}
	if !decode(w, r, &body) {
		return
	}
	request := protocol.AppsCommand{ClusterID: r.PathValue("id"), HostID: r.PathValue("host_id"), Enabled: body.Enabled, ExpectedGeneration: body.ExpectedGeneration}
	c.queueApps(w, user, requestCredential(r), body.RequestID, protocol.AppsHostKind, request.HostID, request, nil)
}

// setAppsRegistry relays PUT /api/v1/clusters/{id}/apps/registries/{server}: add an image registry
// sign-in, or change the one recorded for that address. A blank password keeps the recorded one.
func (c *Controller) setAppsRegistry(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID          string `json:"request_id"`
		Username           string `json:"username"`
		Password           string `json:"password"`
		ExpectedGeneration uint64 `json:"expected_generation"`
	}
	if !decode(w, r, &body) {
		return
	}
	registry := protocol.AppRegistry{Server: protocol.AppRegistryServer(r.PathValue("server")), Username: body.Username, Password: body.Password}
	request := protocol.AppsCommand{ClusterID: r.PathValue("id"), Registry: &registry, ExpectedGeneration: body.ExpectedGeneration}
	c.queueApps(w, user, requestCredential(r), body.RequestID, protocol.AppsRegistryKind, registry.Server, request, nil)
}

// removeAppsRegistry relays DELETE /api/v1/clusters/{id}/apps/registries/{server}.
func (c *Controller) removeAppsRegistry(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID          string `json:"request_id"`
		ExpectedGeneration uint64 `json:"expected_generation"`
	}
	if !decode(w, r, &body) {
		return
	}
	request := protocol.AppsCommand{ClusterID: r.PathValue("id"), Registry: &protocol.AppRegistry{Server: protocol.AppRegistryServer(r.PathValue("server"))}, ExpectedGeneration: body.ExpectedGeneration}
	c.queueApps(w, user, requestCredential(r), body.RequestID, protocol.AppsRegistryRemoveKind, request.Registry.Server, request, nil)
}

// createAppsSwarmNetwork relays POST /api/v1/clusters/{id}/apps/swarm-networks.
func (c *Controller) createAppsSwarmNetwork(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID          string            `json:"request_id"`
		ExpectedGeneration uint64            `json:"expected_generation"`
		ID                 string            `json:"id"`
		Name               string            `json:"name"`
		Internal           bool              `json:"internal"`
		Attachable         bool              `json:"attachable"`
		MTU                int               `json:"mtu"`
		Subnet             string            `json:"subnet"`
		Gateway            string            `json:"gateway"`
		IPRange            string            `json:"ip_range"`
		Labels             map[string]string `json:"labels"`
	}
	if !decode(w, r, &body) {
		return
	}
	network := protocol.AppSwarmNetwork{
		ID:         body.ID,
		Name:       body.Name,
		Internal:   body.Internal,
		Attachable: body.Attachable,
		MTU:        body.MTU,
		Subnet:     body.Subnet,
		Gateway:    body.Gateway,
		IPRange:    body.IPRange,
		Labels:     body.Labels,
	}
	request := protocol.AppsCommand{ClusterID: r.PathValue("id"), SwarmNetwork: &network, ExpectedGeneration: body.ExpectedGeneration}
	c.queueApps(w, user, requestCredential(r), body.RequestID, protocol.AppsSwarmNetworkCreateKind, network.Name, request, nil)
}

// removeAppsSwarmNetwork relays DELETE /api/v1/clusters/{id}/apps/swarm-networks/{network_id}.
func (c *Controller) removeAppsSwarmNetwork(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID          string `json:"request_id"`
		ExpectedGeneration uint64 `json:"expected_generation"`
	}
	if !decode(w, r, &body) {
		return
	}
	networkID := r.PathValue("network_id")
	request := protocol.AppsCommand{ClusterID: r.PathValue("id"), SwarmNetworkID: networkID, ExpectedGeneration: body.ExpectedGeneration}
	c.queueApps(w, user, requestCredential(r), body.RequestID, protocol.AppsSwarmNetworkRemoveKind, networkID, request, nil)
}

// installApp relays POST /api/v1/clusters/{id}/apps. The client may propose the application's ID;
// otherwise Core chooses it.
func (c *Controller) installApp(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID       string                  `json:"request_id"`
		AppID           string                  `json:"app_id"`
		Source          protocol.AppSource      `json:"source"`
		Compose         string                  `json:"compose"`
		Logo            []byte                  `json:"logo"`
		LogoType        string                  `json:"logo_type"`
		Settings        *protocol.AppSettings   `json:"settings"`
		CatalogueDigest optionalCatalogueDigest `json:"catalogue_digest"`
	}
	if !decode(w, r, &body) {
		return
	}
	request := protocol.AppsCommand{ClusterID: r.PathValue("id"), AppID: body.AppID, Source: body.Source, Compose: body.Compose, Logo: body.Logo, LogoType: body.LogoType, Settings: body.Settings, CatalogueDigest: string(body.CatalogueDigest), SwarmNetworksSet: body.Settings != nil && body.Settings.SwarmNetworks != nil}
	c.queueApps(w, user, requestCredential(r), body.RequestID, protocol.AppInstallKind, request.ClusterID, request, nil)
}

// updateApp relays PATCH /api/v1/clusters/{id}/apps/{app_id}.
func (c *Controller) updateApp(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID        string                `json:"request_id"`
		ExpectedRevision uint64                `json:"expected_revision"`
		Settings         *protocol.AppSettings `json:"settings"`
		CatalogueDigest  string                `json:"catalogue_digest"`
		RefreshImages    bool                  `json:"refresh_images"`
		Logo             []byte                `json:"logo"`
		LogoType         string                `json:"logo_type"`
	}
	if !decode(w, r, &body) {
		return
	}
	request := protocol.AppsCommand{ClusterID: r.PathValue("id"), AppID: r.PathValue("app_id"), ExpectedRevision: body.ExpectedRevision, Settings: body.Settings, CatalogueDigest: body.CatalogueDigest,
		RefreshImages: body.RefreshImages, Logo: body.Logo, LogoType: body.LogoType, SwarmNetworksSet: body.Settings != nil && body.Settings.SwarmNetworks != nil}
	c.queueApps(w, user, requestCredential(r), body.RequestID, protocol.AppUpdateKind, request.AppID, request, nil)
}

// powerApp relays POST /api/v1/clusters/{id}/apps/{app_id}/power.
func (c *Controller) powerApp(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID string `json:"request_id"`
		Action    string `json:"action"`
	}
	if !decode(w, r, &body) {
		return
	}
	request := protocol.AppsCommand{ClusterID: r.PathValue("id"), AppID: r.PathValue("app_id"), Action: body.Action}
	c.queueApps(w, user, requestCredential(r), body.RequestID, protocol.AppPowerKind, request.AppID, request, nil)
}

// moveApp relays POST /api/v1/clusters/{id}/apps/{app_id}/move. The master checks the host and
// carries the move out itself.
func (c *Controller) moveApp(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID        string `json:"request_id"`
		ExpectedRevision uint64 `json:"expected_revision"`
		HostID           string `json:"host_id"`
	}
	if !decode(w, r, &body) {
		return
	}
	request := protocol.AppsCommand{ClusterID: r.PathValue("id"), AppID: r.PathValue("app_id"), ExpectedRevision: body.ExpectedRevision, HostID: body.HostID}
	c.queueApps(w, user, requestCredential(r), body.RequestID, protocol.AppMoveKind, request.AppID, request, nil)
}

// rebalanceApp relays POST /api/v1/clusters/{id}/apps/{app_id}/rebalance.
func (c *Controller) rebalanceApp(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID string `json:"request_id"`
	}
	if !decode(w, r, &body) {
		return
	}
	request := protocol.AppsCommand{ClusterID: r.PathValue("id"), AppID: r.PathValue("app_id")}
	c.queueApps(w, user, requestCredential(r), body.RequestID, protocol.AppRebalanceKind, request.AppID, request, nil)
}

// reinstallApp relays POST /api/v1/clusters/{id}/apps/{app_id}/reinstall: a removed application
// whose data was kept is installed again onto its folders, with new settings or its old ones.
func (c *Controller) reinstallApp(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID string                `json:"request_id"`
		Settings  *protocol.AppSettings `json:"settings"`
	}
	if !decode(w, r, &body) {
		return
	}
	request := protocol.AppsCommand{ClusterID: r.PathValue("id"), AppID: r.PathValue("app_id"), Settings: body.Settings, SwarmNetworksSet: body.Settings != nil && body.Settings.SwarmNetworks != nil}
	c.queueApps(w, user, requestCredential(r), body.RequestID, protocol.AppReinstallKind, request.AppID, request, nil)
}

// removeApp relays DELETE /api/v1/clusters/{id}/apps/{app_id}. Deleting the data needs the
// application's name typed as confirmation, checked against the master's report. For a removed
// application whose data was kept, deleting the data forgets it.
func (c *Controller) removeApp(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body protocol.AppRemoveRequest
	if !decode(w, r, &body) {
		return
	}
	kind, request := body.Command(r.PathValue("id"), r.PathValue("app_id"))
	var confirm func(protocol.AppsReport) (int, string)
	if body.DeleteData {
		confirm = func(report protocol.AppsReport) (int, string) {
			app, ok := reportedApp(report, request.AppID)
			if !ok {
				return http.StatusNotFound, "the cluster master reports no such application"
			}
			if name := app.Settings.Name; !confirmedName(body.Confirmation, name) {
				return http.StatusBadRequest, "to delete its data, the confirmation must be the application name " + strconv.Quote(name)
			}
			return 0, ""
		}
	}
	c.queueApps(w, user, requestCredential(r), body.RequestID, kind, request.AppID, request, confirm)
}

// askApps holds one applications round trip to the cluster's fresh master. Nothing it
// carries is stored.
func (c *Controller) askApps(w http.ResponseWriter, r *http.Request, action string, query protocol.AppsQuery) (*protocol.AppsAnswer, bool) {
	if err := query.Valid(action); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return nil, false
	}
	cluster := r.PathValue("id")
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return nil, false
	}
	defer tx.Rollback()
	master, status, err := c.freshClusterMaster(tx, cluster, "ask about applications")
	if err != nil {
		fail(w, status, err.Error())
		return nil, false
	}
	if appsHardwareMissing(w, tx, master, query.Settings) {
		return nil, false
	}
	tx.Rollback()
	request := protocol.ClusterRequest{RequestID: random(), ClusterID: cluster, HostID: master, Action: action, Apps: &query}
	if err := request.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return nil, false
	}
	result, ok := c.relayClusterRequest(w, r, request)
	if !ok {
		return nil, false
	}
	if result.Status != "succeeded" {
		refusal := result.Error
		if refusal == "" {
			refusal = "the cluster master could not answer"
		}
		fail(w, http.StatusConflict, refusal)
		return nil, false
	}
	return result.Apps, true
}

// appsCatalogue serves GET /api/v1/clusters/{id}/apps/catalogue.
func (c *Controller) appsCatalogue(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cached, ok := c.loadCachedCatalogue(w, r, r.PathValue("id"), false)
	if !ok {
		return
	}
	out, err := projectCatalogueResponse(cached.full, r.URL.Query())
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	write(w, http.StatusOK, out)
}

// refreshAppsCatalogue serves POST /api/v1/clusters/{id}/apps/catalogue/refresh: the master
// downloads the catalogue again, then answers it as GET .../apps/catalogue does.
func (c *Controller) refreshAppsCatalogue(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cached, ok := c.loadCachedCatalogue(w, r, r.PathValue("id"), true)
	if !ok {
		return
	}
	out, err := projectCatalogueResponse(cached.full, r.URL.Query())
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	write(w, http.StatusOK, out)
}

// describeApp serves POST /api/v1/clusters/{id}/apps/describe.
func (c *Controller) describeApp(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		protocol.AppsQuery
		CatalogueDigest optionalCatalogueDigest `json:"catalogue_digest"`
	}
	if !decode(w, r, &body) {
		return
	}
	body.AppsQuery.CatalogueDigest = string(body.CatalogueDigest)
	body.AppsQuery.SwarmNetworksSet = body.AppsQuery.Settings != nil && body.AppsQuery.Settings.SwarmNetworks != nil
	if answer, ok := c.askApps(w, r, protocol.AppsRequestDescribe, body.AppsQuery); ok {
		write(w, http.StatusOK, answer.Form)
	}
}

// appScreenshot serves GET /api/v1/clusters/{id}/apps/catalogue/{catalogue_id}/{app_id}/screenshots/{file}.
func (c *Controller) appScreenshot(w http.ResponseWriter, r *http.Request, user, csrf string) {
	query := protocol.AppsQuery{CatalogueID: r.PathValue("catalogue_id"), AppID: r.PathValue("app_id"), Path: "screenshots/" + r.PathValue("file")}
	answer, ok := c.askApps(w, r, protocol.AppsRequestAsset, query)
	if !ok {
		return
	}
	if answer.AssetType != "image/png" && answer.AssetType != "image/jpeg" && answer.AssetType != "image/webp" {
		fail(w, http.StatusBadGateway, "the cluster master answered with something that is not a PNG, JPEG or WebP image")
		return
	}
	w.Header().Set("Content-Type", answer.AssetType)
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	w.Write(answer.Asset)
}

// appLogs serves GET /api/v1/clusters/{id}/apps/{app_id}/logs?lines=N (default 200)&service=&since=.
func (c *Controller) appLogs(w http.ResponseWriter, r *http.Request, user, csrf string) {
	query := protocol.AppsQuery{ApplicationID: r.PathValue("app_id"), Lines: 200, Service: r.URL.Query().Get("service")}
	if raw := r.URL.Query().Get("lines"); raw != "" {
		var err error
		if query.Lines, err = strconv.Atoi(raw); err != nil {
			fail(w, http.StatusBadRequest, "lines must be a number")
			return
		}
	}
	if raw := r.URL.Query().Get("since"); raw != "" {
		var err error
		if query.Since, err = time.Parse(time.RFC3339, raw); err != nil {
			fail(w, http.StatusBadRequest, "since must be an RFC 3339 time")
			return
		}
	}
	if answer, ok := c.askApps(w, r, protocol.AppsRequestLogs, query); ok {
		write(w, http.StatusOK, map[string]string{"logs": answer.Logs})
	}
}

// followAppLogs serves POST /api/v1/clusters/{id}/apps/{app_id}/logs/follow: a single-use ticket for
// a stream of the application's logs from the cluster master, which reads them from the swarm. The
// browser opens it at GET .../logs/follow/{ticket} (browserConsole), as it opens a console.
func (c *Controller) followAppLogs(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var follow protocol.AppLogFollow
	if !decode(w, r, &follow) {
		return
	}
	app := protocol.AppConsole{AppID: r.PathValue("app_id"), Logs: &follow}
	if err := app.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	access, err := c.accountAccess(user)
	if err != nil || access.Disabled {
		fail(w, http.StatusUnauthorized, "account disabled or unavailable")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	cluster := r.PathValue("id")
	master, status, err := c.freshClusterMaster(tx, cluster, "follow application logs")
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	tx.Rollback()
	s := &consoleSession{hostID: master, user: user, credential: sessionCredential(r), app: &app}
	if ticket, ok := c.issueConsole(w, access.FullAccess, s); ok {
		write(w, http.StatusCreated, map[string]any{"ticket": ticket, "app_id": app.AppID, "host_id": master, "expires_at": s.expires.UTC(), "websocket": "/api/v1/clusters/" + cluster + "/apps/" + app.AppID + "/logs/follow/" + ticket})
	}
}

// appsResultValid bounds a brokered applications answer: a failed one carries nothing, a
// succeeded one carries exactly the answer that was asked for.
func appsResultValid(action string, v protocol.ClusterResult) bool {
	rest := v
	rest.RequestID, rest.ClusterID, rest.HostID, rest.Status, rest.Error, rest.ObservedAt, rest.Apps = "", "", "", "", "", time.Time{}, nil
	if !reflect.DeepEqual(rest, protocol.ClusterResult{}) {
		return false
	}
	if v.Status == "failed" {
		return v.Apps == nil
	}
	a := v.Apps
	if a == nil {
		return false
	}
	if action != protocol.AppsRequestBackupFolders && a.BackupFolders != nil || action != protocol.AppsRequestBackupPoint && a.BackupPoint != nil {
		return false
	}
	if action == protocol.AppsRequestFiles {
		return a.Files != nil && a.Catalogue == nil && a.Form == nil && a.Asset == nil && a.AssetType == "" && a.Logs == "" && len(a.Files.Content) <= protocol.AppFileBytesLimit && len(a.Files.Entries) <= protocol.AppFileEntriesLimit && len(a.Files.Volumes) <= 128
	}
	if a.Files != nil {
		return false
	}
	switch action {
	case protocol.AppsRequestCatalogue:
		return a.Catalogue != nil && a.Form == nil && a.Asset == nil && a.Logs == ""
	case protocol.AppsRequestDescribe:
		return a.Form != nil && a.Catalogue == nil && a.Asset == nil && a.Logs == ""
	case protocol.AppsRequestAsset:
		return len(a.Asset) > 0 && len(a.Asset) <= protocol.AppAssetLimit && a.Catalogue == nil && a.Form == nil && a.Logs == ""
	case protocol.AppsRequestLogs:
		return a.Catalogue == nil && a.Form == nil && a.Asset == nil
	case protocol.AppsRequestBackupFolders:
		// Omitted when the application maps no folder.
		return a.Catalogue == nil && a.Form == nil && a.Asset == nil && a.AssetType == "" && a.Logs == "" && len(a.BackupFolders) <= 128 && backupFoldersBounded(a.BackupFolders)
	case protocol.AppsRequestBackupPoint:
		p := a.BackupPoint
		return p != nil && a.Catalogue == nil && a.Form == nil && a.Asset == nil && a.AssetType == "" && a.Logs == "" &&
			len(p.Volumes) <= 128 && len(p.Skipped) <= 128 && len(p.Restore) <= 128
	}
	return false
}

// backupFoldersBounded limits the applications each folder reports as sharing it.
func backupFoldersBounded(folders []protocol.AppBackupFolder) bool {
	return !slices.ContainsFunc(folders, func(f protocol.AppBackupFolder) bool { return len(f.SharedWith) > 128 })
}

// scrubAppAnswers blanks setting answers and extra environment values, which may be
// passwords, from stored install, update and reinstall commands, and registry passwords from
// apps-registry commands, once Core has answered: the master keeps them, and a command that is no
// longer queued or dispatched is never delivered again. It runs with the cluster-join invitation sweep.
func (c *Controller) scrubAppAnswers() {
	rows, err := c.db.Query("SELECT r.operation_id,r.command FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind IN (?,?,?,?) AND o.status NOT IN ('queued','dispatched')", protocol.AppInstallKind, protocol.AppUpdateKind, protocol.AppReinstallKind, protocol.AppsRegistryKind)
	if err != nil {
		return
	}
	scrub := map[string]string{}
	for rows.Next() {
		var opID, raw string
		var cmd protocol.Command
		if rows.Scan(&opID, &raw) != nil || json.Unmarshal([]byte(raw), &cmd) != nil || cmd.Apps == nil {
			continue
		}
		found := false
		if s := cmd.Apps.Settings; s != nil {
			found = len(s.Answers) > 0
			s.Answers = nil
			for i := range s.Advanced.Env {
				found = found || s.Advanced.Env[i].Value != ""
				s.Advanced.Env[i].Value = ""
			}
		}
		if r := cmd.Apps.Registry; r != nil {
			found = found || r.Password != ""
			r.Password = ""
		}
		if b, e := json.Marshal(cmd); found && e == nil {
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
}

func (c *Controller) appFiles(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var files protocol.AppFilesRequest
	if !decode(w, r, &files) {
		return
	}
	if answer, ok := c.askApps(w, r, protocol.AppsRequestFiles, protocol.AppsQuery{ApplicationID: r.PathValue("app_id"), Files: &files}); ok {
		write(w, http.StatusOK, answer.Files)
	}
}
