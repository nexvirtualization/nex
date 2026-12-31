// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/wsock"
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("GET /api/local/v1/cluster/apps", s.auth(s.clusterApps))
		m.HandleFunc("GET /api/local/v1/cluster/apps/usage", s.auth(s.clusterAppsUsage))
		m.HandleFunc("GET /api/local/v1/cluster/apps/catalogue", s.auth(s.clusterAppsCatalogue))
		m.HandleFunc("POST /api/local/v1/cluster/apps/catalogue/refresh", s.auth(s.clusterAppsCatalogueRefresh))
		m.HandleFunc("GET /api/local/v1/cluster/apps/catalogue/{catalogue_id}/{app_id}/screenshots/{file}", s.auth(s.clusterAppScreenshot))
		m.HandleFunc("POST /api/local/v1/cluster/apps/describe", s.auth(s.clusterAppsDescribe))
		m.HandleFunc("POST /api/local/v1/cluster/apps", s.auth(s.clusterAppInstall))
		m.HandleFunc("PATCH /api/local/v1/cluster/apps/{app_id}", s.auth(s.clusterAppUpdate))
		m.HandleFunc("DELETE /api/local/v1/cluster/apps/{app_id}", s.auth(s.clusterAppRemove))
		m.HandleFunc("POST /api/local/v1/cluster/apps/{app_id}/power", s.auth(s.clusterAppPower))
		m.HandleFunc("POST /api/local/v1/cluster/apps/{app_id}/move", s.auth(s.clusterAppMove))
		m.HandleFunc("POST /api/local/v1/cluster/apps/{app_id}/rebalance", s.auth(s.clusterAppRebalance))
		m.HandleFunc("POST /api/local/v1/cluster/apps/{app_id}/reinstall", s.auth(s.clusterAppReinstall))
		m.HandleFunc("PUT /api/local/v1/cluster/apps/hosts/{host_id}", s.auth(s.clusterAppsHost))
		m.HandleFunc("PUT /api/local/v1/cluster/apps/registries/{server}", s.auth(s.clusterAppsRegistrySet))
		m.HandleFunc("DELETE /api/local/v1/cluster/apps/registries/{server}", s.auth(s.clusterAppsRegistryRemove))
		m.HandleFunc("POST /api/local/v1/cluster/apps/swarm-networks", s.auth(s.clusterAppsSwarmNetworkCreate))
		m.HandleFunc("DELETE /api/local/v1/cluster/apps/swarm-networks/{network_id}", s.auth(s.clusterAppsSwarmNetworkRemove))
		m.HandleFunc("GET /api/local/v1/cluster/apps/{app_id}/logs", s.auth(s.clusterAppLogs))
		m.HandleFunc("POST /api/local/v1/cluster/apps/{app_id}/files", s.auth(s.clusterAppFiles))
		m.HandleFunc("GET /api/local/v1/cluster/apps/{app_id}/backup-folders", s.auth(s.clusterAppBackupFolders))
		m.HandleFunc("POST /api/local/v1/cluster/apps/{app_id}/backup", s.auth(s.clusterAppBackupNow))
		m.HandleFunc("POST /api/local/v1/cluster/apps/backup-point", s.auth(s.clusterAppBackupPoint))
		m.HandleFunc("POST /api/local/v1/cluster/app-restore-replace", s.auth(s.clusterAppRestoreReplace))
		m.HandleFunc("POST /api/local/v1/cluster/app-restore-recreate", s.auth(s.clusterAppRestoreRecreate))
		m.HandleFunc("GET /api/local/v1/cluster/apps/{app_id}/logs/follow", s.auth(s.clusterAppLogsFollow))
		m.HandleFunc("GET /api/local/v1/cluster/apps/{app_id}/console", s.auth(s.clusterAppConsole))
	})
}

const (
	appsBodyLimit            = 1 << 20
	appsRequestTimeout       = 60 * time.Second
	appsCatalogueRefreshTime = 135 * time.Second
)

// Test seams for package-local unit tests; production always calls agent/Service directly.
var (
	readClusterAppsReport = agent.ClusterAppsReport
	executeAppsRequest    = agent.ExecuteAppsRequest
	lookupAppCopyHost     = agent.ClusterAppCopyHost
	serveLocalAppConsole  = agent.ServeAppConsole
	forwardAppPeerConsole = (*Service).forwardPeerConsole
)

type localClusterAppsView struct {
	ClusterID  string `json:"cluster_id"`
	Connection string `json:"connection"`
	Supported  bool   `json:"supported"`
	Stale      bool   `json:"stale"`
	ObservedAt string `json:"observed_at,omitempty"`
	protocol.AppsReport
}

func (s *Service) clusterApps(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	report, err := readClusterAppsReport(a.store)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	view := localClusterAppsView{
		ClusterID:  membership.ClusterID,
		Connection: "fresh",
		Supported:  true,
		Stale:      false,
		ObservedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if report != nil {
		view.AppsReport = *report
	}
	if view.Hosts == nil {
		view.Hosts = []protocol.AppsHostStatus{}
	}
	if view.Applications == nil {
		view.Applications = []protocol.AppStatus{}
	}
	reply(w, http.StatusOK, view)
}

type appsResponseBuffer struct {
	header http.Header
	code   int
	buf    bytes.Buffer
}

func (b *appsResponseBuffer) Header() http.Header         { return b.header }
func (b *appsResponseBuffer) WriteHeader(statusCode int)  { b.code = statusCode }
func (b *appsResponseBuffer) Write(p []byte) (int, error) { return b.buf.Write(p) }

func (s *Service) clusterAppsUsage(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	if r.URL.RawQuery != "" {
		fail(w, http.StatusBadRequest, "usage does not accept query parameters")
		return
	}
	req := r.Clone(r.Context())
	u := *r.URL
	u.Path = "/cluster-app-usage"
	u.RawQuery = url.Values{"cluster": {membership.ClusterID}}.Encode()
	req.URL = &u
	rec := &appsResponseBuffer{header: make(http.Header), code: http.StatusOK}
	agent.StatsHandler(s.cfg.AgentStateDir, a.store).ServeHTTP(rec, req)
	if rec.code != http.StatusOK {
		msg := strings.TrimSpace(rec.buf.String())
		if msg == "" {
			msg = "cluster application usage unavailable"
		}
		fail(w, rec.code, msg)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(rec.buf.Bytes())
}

func (s *Service) askAppsMaster(w http.ResponseWriter, r *http.Request, action string, query protocol.AppsQuery, timeout time.Duration) (*protocol.AppsAnswer, bool) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return nil, false
	}
	if err := query.Valid(action); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return nil, false
	}
	if timeout <= 0 {
		timeout = appsRequestTimeout
	}
	extendDeadlines(w, 0, timeout+15*time.Second)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), timeout)
	defer cancel()
	req := protocol.ClusterRequest{
		RequestID: randomID(),
		ClusterID: membership.ClusterID,
		HostID:    a.store.State.HostID,
		Action:    action,
		Apps:      &query,
	}
	result := executeAppsRequest(ctx, a.store, req)
	if result.Status != "succeeded" || result.Apps == nil {
		refusal := result.Error
		if refusal == "" {
			refusal = "the cluster master could not answer"
		}
		fail(w, http.StatusConflict, refusal)
		return nil, false
	}
	return result.Apps, true
}

func (s *Service) clusterAppsCatalogue(w http.ResponseWriter, r *http.Request) {
	answer, ok := s.askAppsMaster(w, r, protocol.AppsRequestCatalogue, protocol.AppsQuery{}, appsRequestTimeout)
	if !ok {
		return
	}
	cat := answer.Catalogue
	if cat == nil {
		cat = &protocol.AppsCatalogue{Sources: []protocol.CatalogueStatus{}, Entries: []protocol.CatalogueEntry{}}
	}
	reply(w, http.StatusOK, cat)
}

func (s *Service) clusterAppsCatalogueRefresh(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireMaster(w); !ok {
		return
	}
	if r.ContentLength != 0 || r.Header.Get("Content-Type") != "" {
		if !decode(w, r, &struct{}{}) {
			return
		}
	}
	answer, ok := s.askAppsMaster(w, r, protocol.AppsRequestCatalogue, protocol.AppsQuery{Refresh: true}, appsCatalogueRefreshTime)
	if !ok {
		return
	}
	cat := answer.Catalogue
	if cat == nil {
		cat = &protocol.AppsCatalogue{Sources: []protocol.CatalogueStatus{}, Entries: []protocol.CatalogueEntry{}}
	}
	reply(w, http.StatusOK, cat)
}

func (s *Service) clusterAppScreenshot(w http.ResponseWriter, r *http.Request) {
	query := protocol.AppsQuery{
		CatalogueID: r.PathValue("catalogue_id"),
		AppID:       r.PathValue("app_id"),
		Path:        "screenshots/" + r.PathValue("file"),
	}
	answer, ok := s.askAppsMaster(w, r, protocol.AppsRequestAsset, query, appsRequestTimeout)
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
	_, _ = w.Write(answer.Asset)
}

func (s *Service) clusterAppsDescribe(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireMaster(w); !ok {
		return
	}
	extendDeadlines(w, appsRequestTimeout, appsRequestTimeout+15*time.Second)
	var query protocol.AppsQuery
	if !decodeLimit(w, r, appsBodyLimit, &query) {
		return
	}
	query.SwarmNetworksSet = query.Settings != nil && query.Settings.SwarmNetworks != nil
	answer, ok := s.askAppsMaster(w, r, protocol.AppsRequestDescribe, query, appsRequestTimeout)
	if !ok {
		return
	}
	reply(w, http.StatusOK, answer.Form)
}

func (s *Service) clusterAppInstall(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var body struct {
		RequestID       string                `json:"request_id"`
		AppID           string                `json:"app_id"`
		Source          protocol.AppSource    `json:"source"`
		Compose         string                `json:"compose"`
		Logo            []byte                `json:"logo"`
		LogoType        string                `json:"logo_type"`
		Settings        *protocol.AppSettings `json:"settings"`
		CatalogueDigest string                `json:"catalogue_digest"`
	}
	if !decodeLimit(w, r, appsBodyLimit, &body) {
		return
	}
	if !protocol.ValidSnapshotOperationID(body.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	appID := body.AppID
	if appID == "" {
		appID = derivedResourceID("app", body.RequestID)
	}
	req := protocol.AppsCommand{
		ClusterID:        membership.ClusterID,
		AppID:            appID,
		Source:           body.Source,
		Compose:          body.Compose,
		Logo:             body.Logo,
		LogoType:         body.LogoType,
		Settings:         body.Settings,
		CatalogueDigest:  body.CatalogueDigest,
		SwarmNetworksSet: body.Settings != nil && body.Settings.SwarmNetworks != nil,
	}
	if err := req.Valid(protocol.AppInstallKind); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.CatalogueDigest != "" {
		req.Source.Kind = protocol.AppSourceCatalogueExact
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        protocol.AppInstallKind,
		Apps:        &req,
	})
}

func (s *Service) clusterAppUpdate(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var body struct {
		RequestID        string                `json:"request_id"`
		ExpectedRevision uint64                `json:"expected_revision"`
		Settings         *protocol.AppSettings `json:"settings"`
		CatalogueDigest  string                `json:"catalogue_digest"`
		RefreshImages    bool                  `json:"refresh_images"`
		Logo             []byte                `json:"logo"`
		LogoType         string                `json:"logo_type"`
	}
	if !decodeLimit(w, r, appsBodyLimit, &body) {
		return
	}
	if !protocol.ValidSnapshotOperationID(body.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	req := protocol.AppsCommand{
		ClusterID:        membership.ClusterID,
		AppID:            r.PathValue("app_id"),
		ExpectedRevision: body.ExpectedRevision,
		Settings:         body.Settings,
		CatalogueDigest:  body.CatalogueDigest,
		RefreshImages:    body.RefreshImages,
		Logo:             body.Logo,
		LogoType:         body.LogoType,
		SwarmNetworksSet: body.Settings != nil && body.Settings.SwarmNetworks != nil,
	}
	if err := req.Valid(protocol.AppUpdateKind); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        protocol.AppUpdateKind,
		Apps:        &req,
	})
}

func (s *Service) clusterAppRemove(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var body protocol.AppRemoveRequest
	if !decode(w, r, &body) {
		return
	}
	if !protocol.ValidSnapshotOperationID(body.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	kind, req := body.Command(membership.ClusterID, r.PathValue("app_id"))
	if err := req.Valid(kind); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.DeleteData && !s.clusterCommandKnown(r.Context(), body.RequestID) {
		app, found := findClusterAppOrKept(membership.Apps, req.AppID)
		if !found {
			fail(w, http.StatusNotFound, "the cluster master reports no such application")
			return
		}
		if name := app.Settings.Name; name == "" || !strings.EqualFold(strings.TrimSpace(body.Confirmation), strings.TrimSpace(name)) {
			fail(w, http.StatusBadRequest, "to delete its data, the confirmation must be the application name "+strconv.Quote(name))
			return
		}
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        kind,
		Apps:        &req,
	})
}

func findClusterAppOrKept(apps *protocol.ClusterApps, appID string) (protocol.Application, bool) {
	if apps == nil {
		return protocol.Application{}, false
	}
	if app, ok := apps.Application(appID); ok {
		return app, true
	}
	if i := slices.IndexFunc(apps.Kept, func(k protocol.AppKept) bool { return k.Application.ID == appID }); i >= 0 {
		return apps.Kept[i].Application, true
	}
	return protocol.Application{}, false
}

func (s *Service) clusterAppPower(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var body struct {
		RequestID string `json:"request_id"`
		Action    string `json:"action"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !protocol.ValidSnapshotOperationID(body.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	req := protocol.AppsCommand{
		ClusterID: membership.ClusterID,
		AppID:     r.PathValue("app_id"),
		Action:    body.Action,
	}
	if err := req.Valid(protocol.AppPowerKind); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        protocol.AppPowerKind,
		Apps:        &req,
	})
}

func (s *Service) clusterAppMove(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var body struct {
		RequestID        string `json:"request_id"`
		ExpectedRevision uint64 `json:"expected_revision"`
		HostID           string `json:"host_id"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !protocol.ValidSnapshotOperationID(body.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	req := protocol.AppsCommand{
		ClusterID:        membership.ClusterID,
		AppID:            r.PathValue("app_id"),
		ExpectedRevision: body.ExpectedRevision,
		HostID:           body.HostID,
	}
	if err := req.Valid(protocol.AppMoveKind); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        protocol.AppMoveKind,
		Apps:        &req,
	})
}

func (s *Service) clusterAppRebalance(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var body struct {
		RequestID string `json:"request_id"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !protocol.ValidSnapshotOperationID(body.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	req := protocol.AppsCommand{
		ClusterID: membership.ClusterID,
		AppID:     r.PathValue("app_id"),
	}
	if err := req.Valid(protocol.AppRebalanceKind); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        protocol.AppRebalanceKind,
		Apps:        &req,
	})
}

func (s *Service) clusterAppReinstall(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var body struct {
		RequestID string                `json:"request_id"`
		Settings  *protocol.AppSettings `json:"settings"`
	}
	if !decodeLimit(w, r, appsBodyLimit, &body) {
		return
	}
	if !protocol.ValidSnapshotOperationID(body.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	req := protocol.AppsCommand{
		ClusterID:        membership.ClusterID,
		AppID:            r.PathValue("app_id"),
		Settings:         body.Settings,
		SwarmNetworksSet: body.Settings != nil && body.Settings.SwarmNetworks != nil,
	}
	if err := req.Valid(protocol.AppReinstallKind); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        protocol.AppReinstallKind,
		Apps:        &req,
	})
}

func (s *Service) clusterAppsHost(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var body struct {
		RequestID          string `json:"request_id"`
		Enabled            bool   `json:"enabled"`
		ExpectedGeneration uint64 `json:"expected_generation"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !protocol.ValidSnapshotOperationID(body.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	req := protocol.AppsCommand{
		ClusterID:          membership.ClusterID,
		HostID:             r.PathValue("host_id"),
		Enabled:            body.Enabled,
		ExpectedGeneration: body.ExpectedGeneration,
	}
	if err := req.Valid(protocol.AppsHostKind); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        protocol.AppsHostKind,
		Apps:        &req,
	})
}

func (s *Service) clusterAppsRegistrySet(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var body struct {
		RequestID          string `json:"request_id"`
		Username           string `json:"username"`
		Password           string `json:"password"`
		ExpectedGeneration uint64 `json:"expected_generation"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !protocol.ValidSnapshotOperationID(body.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	registry := protocol.AppRegistry{
		Server:   protocol.AppRegistryServer(r.PathValue("server")),
		Username: body.Username,
		Password: body.Password,
	}
	req := protocol.AppsCommand{
		ClusterID:          membership.ClusterID,
		Registry:           &registry,
		ExpectedGeneration: body.ExpectedGeneration,
	}
	if err := req.Valid(protocol.AppsRegistryKind); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        protocol.AppsRegistryKind,
		Apps:        &req,
	})
}

func (s *Service) clusterAppsRegistryRemove(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var body struct {
		RequestID          string `json:"request_id"`
		ExpectedGeneration uint64 `json:"expected_generation"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !protocol.ValidSnapshotOperationID(body.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	req := protocol.AppsCommand{
		ClusterID:          membership.ClusterID,
		Registry:           &protocol.AppRegistry{Server: protocol.AppRegistryServer(r.PathValue("server"))},
		ExpectedGeneration: body.ExpectedGeneration,
	}
	if err := req.Valid(protocol.AppsRegistryRemoveKind); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        protocol.AppsRegistryRemoveKind,
		Apps:        &req,
	})
}

func (s *Service) clusterAppsSwarmNetworkCreate(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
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
	if !protocol.ValidSnapshotOperationID(body.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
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
	req := protocol.AppsCommand{
		ClusterID:          membership.ClusterID,
		SwarmNetwork:       &network,
		ExpectedGeneration: body.ExpectedGeneration,
	}
	if err := req.Valid(protocol.AppsSwarmNetworkCreateKind); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        protocol.AppsSwarmNetworkCreateKind,
		Apps:        &req,
	})
}

func (s *Service) clusterAppsSwarmNetworkRemove(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var body struct {
		RequestID          string `json:"request_id"`
		ExpectedGeneration uint64 `json:"expected_generation"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !protocol.ValidSnapshotOperationID(body.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	req := protocol.AppsCommand{
		ClusterID:          membership.ClusterID,
		SwarmNetworkID:     r.PathValue("network_id"),
		ExpectedGeneration: body.ExpectedGeneration,
	}
	if err := req.Valid(protocol.AppsSwarmNetworkRemoveKind); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        protocol.AppsSwarmNetworkRemoveKind,
		Apps:        &req,
	})
}

func (s *Service) clusterAppLogs(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireMaster(w); !ok {
		return
	}
	query := protocol.AppsQuery{
		ApplicationID: r.PathValue("app_id"),
		Lines:         200,
		Service:       r.URL.Query().Get("service"),
	}
	if raw := r.URL.Query().Get("lines"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			fail(w, http.StatusBadRequest, "lines must be a number")
			return
		}
		query.Lines = n
	}
	if raw := r.URL.Query().Get("since"); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			fail(w, http.StatusBadRequest, "since must be an RFC 3339 time")
			return
		}
		query.Since = t
	}
	answer, ok := s.askAppsMaster(w, r, protocol.AppsRequestLogs, query, appsRequestTimeout)
	if !ok {
		return
	}
	reply(w, http.StatusOK, map[string]string{"logs": answer.Logs})
}

func (s *Service) clusterAppFiles(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireMaster(w); !ok {
		return
	}
	extendDeadlines(w, appsRequestTimeout, appsRequestTimeout+30*time.Second)
	var files protocol.AppFilesRequest
	if !decodeLimit(w, r, appsBodyLimit, &files) {
		return
	}
	answer, ok := s.askAppsMaster(w, r, protocol.AppsRequestFiles, protocol.AppsQuery{
		ApplicationID: r.PathValue("app_id"),
		Files:         &files,
	}, appsRequestTimeout)
	if !ok {
		return
	}
	reply(w, http.StatusOK, answer.Files)
}

func (s *Service) clusterAppBackupFolders(w http.ResponseWriter, r *http.Request) {
	answer, ok := s.askAppsMaster(w, r, protocol.AppsRequestBackupFolders, protocol.AppsQuery{
		ApplicationID: r.PathValue("app_id"),
	}, appsRequestTimeout)
	if !ok {
		return
	}
	folders := answer.BackupFolders
	if folders == nil {
		folders = []protocol.AppBackupFolder{}
	}
	reply(w, http.StatusOK, folders)
}

func (s *Service) clusterAppBackupPoint(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireMaster(w); !ok {
		return
	}
	var query protocol.AppsQuery
	if !decodeLimit(w, r, appsBodyLimit, &query) {
		return
	}
	answer, ok := s.askAppsMaster(w, r, protocol.AppsRequestBackupPoint, query, appsRequestTimeout)
	if !ok {
		return
	}
	reply(w, http.StatusOK, answer.BackupPoint)
}

func (s *Service) clusterAppBackupNow(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireMaster(w); !ok {
		return
	}
	var body struct {
		RequestID    string          `json:"request_id"`
		RepositoryID string          `json:"repository_id"`
		Consistency  string          `json:"consistency,omitempty"`
		Folders      map[string]bool `json:"folders,omitempty"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !protocol.ValidSnapshotOperationID(body.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	req := protocol.AppBackupNowRequest{
		AppID:        r.PathValue("app_id"),
		RepositoryID: body.RepositoryID,
		Consistency:  body.Consistency,
		Folders:      body.Folders,
	}
	if err := req.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.submitAppBackupCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        protocol.BackupKindAppBackupNow,
		AppBackup:   &req,
	})
}

func (s *Service) clusterAppRestoreReplace(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireMaster(w); !ok {
		return
	}
	var body struct {
		RequestID string `json:"request_id"`
		protocol.AppRestoreReplaceRequest
	}
	if !decode(w, r, &body) {
		return
	}
	req := body.AppRestoreReplaceRequest
	if !protocol.ValidSnapshotOperationID(body.RequestID) || body.RequestID == req.RecoveryPointID {
		fail(w, http.StatusBadRequest, "a stable request_id distinct from the recovery point is required")
		return
	}
	if err := req.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.submitAppBackupCommand(w, r, protocol.Command{
		OperationID:       body.RequestID,
		Kind:              protocol.BackupKindAppRestoreReplace,
		AppRestoreReplace: &req,
	})
}

func (s *Service) clusterAppRestoreRecreate(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireMaster(w); !ok {
		return
	}
	var body struct {
		RequestID string `json:"request_id"`
		protocol.AppRestoreRecreateRequest
	}
	if !decodeLimit(w, r, appsBodyLimit, &body) {
		return
	}
	req := body.AppRestoreRecreateRequest
	if !protocol.ValidSnapshotOperationID(body.RequestID) || body.RequestID == req.RecoveryPointID {
		fail(w, http.StatusBadRequest, "a stable request_id distinct from the recovery point is required")
		return
	}
	if err := req.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.submitAppBackupCommand(w, r, protocol.Command{
		OperationID:        body.RequestID,
		Kind:               protocol.BackupKindAppRestoreRecreate,
		AppRestoreRecreate: &req,
	})
}

func (s *Service) submitAppBackupCommand(w http.ResponseWriter, r *http.Request, cmd protocol.Command) {
	extendDeadlines(w, 0, appsRequestTimeout)
	replayed := false
	if existing, err := s.requestBackup(r.Context(), agent.BackupRequest{OperationID: cmd.OperationID}); err == nil && existing.Err == nil && existing.Result != nil {
		replayed = true
	}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &cmd})
	if err == nil {
		err = response.Err
	}
	if err != nil {
		writeAppBackupError(w, err)
		return
	}
	if response.Result == nil {
		fail(w, http.StatusServiceUnavailable, "backup operation result unavailable")
		return
	}
	status := http.StatusAccepted
	if replayed {
		status = http.StatusOK
	}
	reply(w, status, agent.ClusterOperation{
		OperationID: response.Result.OperationID,
		Kind:        cmd.Kind,
		Status:      response.Result.Status,
		Error:       response.Result.Error,
	})
}

func writeAppBackupError(w http.ResponseWriter, err error) {
	if errors.Is(err, agent.ErrBackupUnavailable) {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	writeBackupError(w, err)
}

func (s *Service) clusterAppLogsFollow(w http.ResponseWriter, r *http.Request) {
	if !viaRootSocket(r) && r.Header.Get("Origin") != "https://"+r.Host {
		fail(w, http.StatusForbidden, "same-origin request required")
		return
	}
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	follow := protocol.AppLogFollow{Service: q.Get("service")}
	if raw := q.Get("lines"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			fail(w, http.StatusBadRequest, "lines must be a number")
			return
		}
		follow.Lines = n
	}
	if raw := q.Get("since"); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			fail(w, http.StatusBadRequest, "since must be an RFC 3339 time")
			return
		}
		follow.Since = t
	}
	app := protocol.AppConsole{AppID: r.PathValue("app_id"), Logs: &follow}
	if err := app.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if membership.Apps == nil {
		fail(w, http.StatusNotFound, "the cluster master reports no such application")
		return
	}
	if _, exists := membership.Apps.Application(app.AppID); !exists {
		fail(w, http.StatusNotFound, "the cluster master reports no such application")
		return
	}
	s.serveAppConsoleWS(w, r, app)
}

func (s *Service) clusterAppConsole(w http.ResponseWriter, r *http.Request) {
	if !viaRootSocket(r) && r.Header.Get("Origin") != "https://"+r.Host {
		fail(w, http.StatusForbidden, "same-origin request required")
		return
	}
	a, _, ok := s.requireMaster(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	app := protocol.AppConsole{
		AppID:   r.PathValue("app_id"),
		Task:    q.Get("task"),
		Command: q.Get("command"),
		User:    q.Get("user"),
	}
	if err := app.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	hostID, err := lookupAppCopyHost(a.store, app.AppID, app.Task)
	if err != nil {
		if errors.Is(err, agent.ErrClusterCommandNotFound) {
			fail(w, http.StatusNotFound, "the cluster master reports no such application")
			return
		}
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if hostID == a.store.State.HostID {
		s.serveAppConsoleWS(w, r, app)
		return
	}
	peerQuery := url.Values{
		"kind":   {"app"},
		"app_id": {app.AppID},
		"task":   {app.Task},
	}
	if app.Command != "" {
		peerQuery.Set("command", app.Command)
	}
	if app.User != "" {
		peerQuery.Set("user", app.User)
	}
	forwardAppPeerConsole(s, w, r, a, hostID, peerQuery.Encode())
}

func (s *Service) serveAppConsoleWS(w http.ResponseWriter, r *http.Request, app protocol.AppConsole) {
	ws, err := wsock.Accept(w, r)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.wg.Add(1)
	defer s.wg.Done()
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, func() {
		cancel()
		ws.Close()
	})
	defer stop()
	_ = serveLocalAppConsole(ctx, io.ReadWriteCloser(ws), app)
}
