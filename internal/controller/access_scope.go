// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bytes"
	"cmp"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// accessPlaces maps every site, cluster, host, resource, resource operation and appliance ID to
// its site and cluster. A host outside its cluster's active membership (pending or unassigned) has
// neither, so only a global entry covers it. The first row for an ID wins and operation IDs come last,
// so one chosen by a client (some take the request_id) cannot take any other ID's place.
func (c *Controller) accessPlaces() (map[string][2]string, error) {
	return c.accessPlacesQ(c.readDB)
}

func (c *Controller) accessPlacesQ(q sqlQuerier) (map[string][2]string, error) {
	places := map[string][2]string{}
	rows, err := q.Query(`SELECT id,id,'' FROM sites
	 UNION ALL SELECT c.id,c.site_id,c.id FROM clusters c
	 UNION ALL SELECT id,'','' FROM hosts WHERE id NOT IN (SELECT id FROM active_cluster_hosts)
	 UNION ALL SELECT x.id,c.site_id,c.id FROM (SELECT id,cluster_id FROM active_cluster_hosts UNION ALL SELECT id,cluster_id FROM active_cluster_resources
	  UNION ALL SELECT id,cluster_id FROM appliances) x JOIN clusters c ON c.id=x.cluster_id
	 UNION ALL SELECT r.operation_id,c.site_id,c.id FROM active_cluster_resources r JOIN clusters c ON c.id=r.cluster_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, site, cluster string
		if err := rows.Scan(&id, &site, &cluster); err != nil {
			return nil, err
		}
		if _, taken := places[id]; !taken {
			places[id] = [2]string{site, cluster}
		}
	}
	return places, rows.Err()
}

func bufferAccessRequest(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		fail(w, 400, "invalid request body")
		return nil, false
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	return raw, true
}

// streamRoutes are the console and log streams: their ticket already names the account and the
// target, and they hijack the connection, so they are never buffered for projection.
var streamRoutes = []string{"GET /api/v1/vms/{id}/console/{ticket}", "GET /api/v1/hosts/{id}/console/{ticket}",
	"GET /api/v1/clusters/{id}/apps/{app_id}/console/{ticket}", "GET /api/v1/clusters/{id}/apps/{app_id}/logs/follow/{ticket}"}

// contentRoutes return content their permission grants whole (file listings and contents, logs,
// diagnostic bundles), so once authorized a successful response passes unprojected and uncapped.
// authorizeAccess has already resolved the files routes' operation to a files permission.
var contentRoutes = []string{"POST /api/v1/clusters/{id}/apps/{app_id}/files", "GET /api/v1/clusters/{id}/apps/{app_id}/logs",
	"GET /api/v1/hosts/{id}/diagnostics/{diagnostic_id}", "GET /api/v1/clusters/{id}/backup-repositories/{repo_id}/files",
	"GET /api/v1/hosts/{id}/apps/processes",
	"POST /api/v1/storage/{id}/files"}

// accessTarget is a place a route acts on: kind is "cluster", "vm", "host", "resource" or "site".
type accessTarget struct{ kind, id string }

// migrateConfirmBody reports whether body carries one valid explicit confirm_powered_off
// attestation. migrateVM never resolves target_host_id for an explicit confirmation (the failed
// move's target may since have been ejected, and Core matches it against the recorded move), so
// scope authorization follows the VM's cluster alone.
func migrateConfirmBody(body []byte) bool {
	if _, ok := bodyField(body, "confirm_powered_off"); !ok {
		return false
	}
	var req migrateRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(&req) == nil && !req.ConfirmPoweredOff.IsZero() && req.ConfirmPoweredOff.Valid(req.SourcePoweredOff) == nil
}

// accessTargets lists the places a route's resolver names, from the path, the query or the buffered
// body. It reports false when a body field is missing, not a string, or named more than once.
func accessTargets(r *http.Request, resolve scopeResolver, body []byte) ([]accessTarget, bool) {
	id := r.PathValue("id")
	fromBody := func(kind, field string) ([]accessTarget, bool) {
		value, ok := bodyField(body, field)
		text, isString := value.(string)
		return []accessTarget{{kind, text}}, ok && isString
	}
	switch resolve {
	case resolveCluster:
		return []accessTarget{{"cluster", id}}, true
	case resolveVM:
		return []accessTarget{{"vm", id}}, true
	case resolveHost:
		return []accessTarget{{"host", id}}, true
	case resolveResource:
		return []accessTarget{{"resource", id}}, true
	case resolveSite:
		return []accessTarget{{"site", id}}, true
	case resolveBody:
		switch r.Pattern {
		case "POST /api/v1/media": // the upload streams the ISO; its storage is in the query
			return []accessTarget{{"resource", r.URL.Query().Get("storage_id")}}, true
		case "GET /api/v1/storage/credentials", "GET /api/v1/storage/credentials/{request_id}":
			return []accessTarget{{"cluster", r.URL.Query().Get("cluster_id")}}, true
		case "POST /api/v1/media/download":
			return fromBody("resource", "storage_id")
		case "POST /api/v1/enrollment-tokens":
			return fromBody("site", "site_id")
		}
		return fromBody("cluster", "cluster_id")
	case resolveDual:
		// The route's own place comes from its path; the handler also acts on a second id that may
		// belong to another cluster, so that place must pass too.
		targets := []accessTarget{{"cluster", id}}
		switch {
		case strings.Contains(r.Pattern, " /api/v1/vms/"):
			targets = []accessTarget{{"vm", id}}
		case strings.Contains(r.Pattern, " /api/v1/networks/"):
			targets = []accessTarget{{"resource", id}}
		}
		var second []accessTarget
		ok := true
		switch r.Pattern {
		case "POST /api/v1/vms/{id}/disks/attach", "POST /api/v1/vms/{id}/disks/migrate":
			second, ok = fromBody("resource", "storage_id")
		case "POST /api/v1/clusters/{id}/site":
			second, ok = fromBody("site", "site_id")
		case "POST /api/v1/vms/{id}/cross-site/cancel", "POST /api/v1/vms/{id}/cross-site/remove-source-copy":
			second, ok = fromBody("cluster", "source_cluster_id")
		case "POST /api/v1/vms/{id}/cross-site/preflight", "POST /api/v1/vms/{id}/cross-site/migrate":
			second, ok = fromBody("host", "destination_host_id")
		case "POST /api/v1/vms/{id}/migrate":
			if !migrateConfirmBody(body) {
				second, ok = fromBody("host", "target_host_id")
			}
		case "POST /api/v1/vms/{id}/migrate-preview":
			second, ok = fromBody("host", "target_host_id")
		case "POST /api/v1/clusters/{id}/backup-restore/preview", "POST /api/v1/clusters/{id}/members", "POST /api/v1/clusters/{id}/master", "POST /api/v1/clusters/{id}/master/cancel":
			second, ok = fromBody("host", "host_id")
		case "PUT /api/v1/networks/{id}/host-uplinks/{host_id}", "PUT /api/v1/networks/{id}/host-transports/{host_id}":
			second, ok = fromBody("cluster", "cluster_id")
			second = append(second, accessTarget{"host", r.PathValue("host_id")})
		default: // cluster member routes: the member is the path host
			second = []accessTarget{{"host", r.PathValue("host_id")}}
		}
		return append(targets, second...), ok
	}
	return nil, false
}

// accessPlace finds the site and cluster of a target; a site target has no cluster.
func (c *Controller) accessPlace(target accessTarget) (site, cluster string, found bool) {
	var err error
	switch target.kind {
	case "site":
		err = c.readDB.QueryRow("SELECT id FROM sites WHERE id=?", target.id).Scan(&site)
		return site, "", err == nil
	case "vm":
		if _, cluster, _, _, err = c.vmPlacement(target.id); err == sql.ErrNoRows {
			_, cluster, _, err = c.unfinishedVM(target.id)
		}
	case "host": // a host outside its cluster's active membership has no place: only a global entry covers it
		err = c.readDB.QueryRow("SELECT coalesce((SELECT cluster_id FROM active_cluster_hosts WHERE id=h.id),'') FROM hosts h WHERE id=?", target.id).Scan(&cluster)
		if err == nil && cluster == "" {
			return "", "", true
		}
	case "resource":
		err = c.readDB.QueryRow("SELECT cluster_id FROM active_cluster_resources WHERE id=?", target.id).Scan(&cluster)
	default:
		cluster = target.id
	}
	if err == nil {
		err = c.readDB.QueryRow("SELECT site_id FROM clusters WHERE id=?", cluster).Scan(&site)
	}
	return site, cluster, err == nil
}

// allowsInCluster reports whether access allows permission in cluster at its current site.
func (c *Controller) allowsInCluster(access accountAccess, permission, cluster string) bool {
	site, _, found := c.accessPlace(accessTarget{"cluster", cluster})
	return found && access.allows(permission, site, cluster)
}

// authorizeAccess applies the route's rule. A place no entry covers is answered 404, so its existence
// is not disclosed; a covered place without the permission is 403. body is the request admin buffered.
func (c *Controller) authorizeAccess(w http.ResponseWriter, r *http.Request, access accountAccess, body []byte) bool {
	if access.FullAccess {
		return true
	}
	rule, ok := routeRules[r.Pattern]
	if !ok || rule.permission == fullAccessOnly {
		fail(w, 403, "full access required")
		return false
	}
	var targets []accessTarget
	var places [][2]string // site and cluster
	switch rule.resolve {
	case resolveNone, resolveList:
		return true
	case resolveGlobal:
		places = [][2]string{{"", ""}} // only a global entry reaches no site and no cluster
	case resolveAnyEntry:
		for _, entry := range access.Access { // the route acts on no place: an entry at any scope counts
			places = append(places, [2]string{entry.Scope.SiteID, entry.Scope.ClusterID})
		}
	default:
		if targets, ok = accessTargets(r, rule.resolve, body); !ok {
			fail(w, 404, "resource not found")
			return false
		}
		for _, target := range targets {
			site, cluster, found := c.accessPlace(target)
			if !found || !access.covers(site, cluster) {
				fail(w, 404, "resource not found")
				return false
			}
			places = append(places, [2]string{site, cluster})
		}
	}
	permission := rule.permission
	// Restore operators may select a point. Filtering by test results would
	// disclose those results through the page total.
	if r.Pattern == "GET /api/v1/clusters/{id}/backup-catalog" && !r.URL.Query().Has("restore_test") && access.allows("restore.new", places[0][0], places[0][1]) {
		permission = "restore.new"
	}
	if rule.operation != nil {
		if permission, ok = rule.operation(r, body); !ok {
			fail(w, 403, "operation not permitted")
			return false
		}
	}
	required := append([]string{permission}, rule.extra...)
	allowed := func(place [2]string) bool {
		for _, p := range required {
			if !access.allows(p, place[0], place[1]) {
				return false
			}
		}
		return true
	}
	refused := slices.ContainsFunc(places, func(place [2]string) bool { return !allowed(place) })
	if rule.resolve == resolveAnyEntry {
		refused = !slices.ContainsFunc(places, allowed)
	}
	if refused {
		fail(w, 403, strings.Join(required, " and ")+" permission required")
		return false
	}
	vms := bodyVMs(r.Pattern, body)
	if len(targets) > 0 && targets[0].kind == "vm" && permission != "inventory.read" {
		vms = append(vms, targets[0].id)
	}
	if len(vms) > 0 && !access.allows("controller.appliance", "", "") {
		named, _ := json.Marshal(vms)
		var protected bool
		if err := c.db.QueryRow("SELECT EXISTS(SELECT 1 FROM appliances WHERE id IN (SELECT value FROM json_each(?)))", string(named)).Scan(&protected); err != nil {
			fail(w, 500, "scope lookup failed")
			return false
		}
		if protected {
			fail(w, 403, "protected Controller VMs also need controller.appliance")
			return false
		}
	}
	if !access.allows("controller.update", "", "") && c.swapsController(r, body) {
		fail(w, 403, "replacing the Controller's image also needs controller.update")
		return false
	}
	if r.Pattern == "POST /api/v1/vms/{id}/backup" {
		return c.backupRepositoryInCluster(w, places[0][1], body)
	}
	return true
}

// swapsController reports whether the request can replace the Controller's own image: a host update
// applied with scope "controller", or starting or resuming a rollout on the cluster that runs the
// Controller VM, whose first phase swaps it (a resume retries a swap that paused). A failed lookup
// counts as a swap.
func (c *Controller) swapsController(r *http.Request, body []byte) bool {
	switch r.Pattern {
	case "POST /api/v1/hosts/{id}/updates/{action}":
		var v struct {
			Scope string `json:"scope"`
		}
		return r.PathValue("action") == "apply" && (json.Unmarshal(body, &v) != nil || v.Scope == "controller")
	case "POST /api/v1/clusters/{id}/updates/rollouts", "POST /api/v1/clusters/{id}/updates/rollouts/{rollout_id}/control":
		var v struct {
			Action string `json:"action"`
		}
		if strings.HasSuffix(r.Pattern, "/control") && json.Unmarshal(body, &v) == nil && v.Action != "resume" {
			return false
		}
		runs := true
		c.db.QueryRow("SELECT EXISTS(SELECT 1 FROM appliances WHERE cluster_id=?)", r.PathValue("id")).Scan(&runs)
		return runs
	}
	return false
}

// bodyVMRoutes name existing VMs in their body: a restore over a VM, a preferred restore ID, a
// policy's VM selection and a policy run for one VM. A protected Controller VM among them also needs
// controller.appliance, as it does in a VM route's path.
var bodyVMRoutes = []string{"POST /api/v1/clusters/{id}/backup-restore/preview", "POST /api/v1/clusters/{id}/backup-restore-replace", "POST /api/v1/clusters/{id}/backup-restore",
	"POST /api/v1/clusters/{id}/backup-policies", "PUT /api/v1/clusters/{id}/backup-policies/{policy_id}",
	"POST /api/v1/clusters/{id}/backup-policies/{policy_id}/run-now",
	"POST /api/v1/clusters/{id}/snapshot-policies", "PUT /api/v1/clusters/{id}/snapshot-policies/{policy_id}"}

// bodyVMs lists the VM IDs a bodyVMRoutes request names, decoded as its handler decodes them.
func bodyVMs(pattern string, body []byte) []string {
	var named struct {
		VMID         string   `json:"vm_id"`
		OriginalVMID string   `json:"original_vm_id"`
		NewVMID      string   `json:"new_vm_id"`
		VMIDs        []string `json:"vm_ids"`
	}
	if !slices.Contains(bodyVMRoutes, pattern) || json.Unmarshal(body, &named) != nil {
		return nil
	}
	return append(named.VMIDs, named.VMID, named.OriginalVMID, named.NewVMID)
}

// backupRepositoryInCluster refuses a VM backup to a repository the cluster master does not report.
func (c *Controller) backupRepositoryInCluster(w http.ResponseWriter, cluster string, body []byte) bool {
	var request backupNowAPIRequest
	if json.Unmarshal(body, &request) != nil {
		fail(w, 400, "invalid request body")
		return false
	}
	var inventory string
	if err := c.db.QueryRow("SELECT h.inventory FROM clusters p JOIN active_cluster_hosts h ON h.id=p.master_host_id AND h.cluster_id=p.id WHERE p.id=?", cluster).Scan(&inventory); err != nil {
		fail(w, 503, "backup repository inventory unavailable")
		return false
	}
	var observed protocol.Inventory
	if json.Unmarshal([]byte(inventory), &observed) != nil || observed.Managed == nil || !observed.Managed.BackupRepositoriesReported {
		fail(w, 503, "backup repository inventory unavailable")
		return false
	}
	for _, repo := range observed.Managed.BackupRepositories {
		if repo.ID == request.RepositoryID && repo.ClusterID == cluster {
			return true
		}
	}
	fail(w, 404, "backup repository not found in this cluster")
	return false
}

// scopedResponseLimit caps a JSON response buffered for projection.
var scopedResponseLimit = 32 << 20

// accessResponse buffers a JSON response for projection. A successful response of any other type
// (a file or image the route's permission grants), or any successful response of a content route,
// goes straight to the client.
type accessResponse struct {
	w                          http.ResponseWriter
	header                     http.Header
	status                     int
	body                       bytes.Buffer
	content, oversized, direct bool
}

func (response *accessResponse) Header() http.Header { return response.header }
func (response *accessResponse) WriteHeader(status int) {
	if response.status != 0 {
		return
	}
	response.status = status
	if status < 400 && (response.content || !strings.HasPrefix(response.header.Get("Content-Type"), "application/json")) {
		response.direct = true
		maps.Copy(response.w.Header(), response.header)
		response.w.WriteHeader(status)
	}
}
func (response *accessResponse) Write(body []byte) (int, error) {
	if response.status == 0 {
		response.WriteHeader(200)
	}
	if response.direct {
		return response.w.Write(body)
	}
	if response.body.Len()+len(body) > scopedResponseLimit {
		response.oversized = true
		return 0, fmt.Errorf("scoped response exceeds limit")
	}
	return response.body.Write(body)
}

// Unwrap lets handlers set connection deadlines (the ISO upload does). It hands out the client's
// writer even while the response is buffered, so a handler that flushed through it would send
// headers before the projection: no handler flushes today, and one that needs to must not be
// projected.
func (response *accessResponse) Unwrap() http.ResponseWriter { return response.w }

func selectAccessFields(value any, fields string) map[string]any {
	object, _ := value.(map[string]any)
	out := map[string]any{}
	for _, field := range strings.Fields(fields) {
		if value, ok := object[field]; ok {
			out[field] = value
		}
	}
	return out
}

func accessString(value any, key string) string {
	object, _ := value.(map[string]any)
	text, _ := object[key].(string)
	return text
}

func safeAccessOperation(value any) map[string]any {
	out := selectAccessFields(value, "id host_id kind request_id status created_at updated_at vm_id action detached_id")
	if message := accessString(value, "error"); message != "" {
		out["error"] = "Operation needs administrator attention."
		if message == protocol.BackupCancelledMessage && out["status"] == "failed" && protocol.IsBackupCaptureKind(accessString(value, "kind")) {
			out["error"] = message
		}
	}
	return out
}

func safeAccessHost(value any) map[string]any {
	out := selectAccessFields(value, "id cluster_id hostname revoked last_seen connection capabilities")
	object, _ := value.(map[string]any)
	inventory, ok := object["inventory"].(map[string]any)
	if ok {
		observed := selectAccessFields(inventory, "observed_at current_usage hostname cpu_model cpu_models cpu_count memory_bytes virtualization os_version agent_version uptime_seconds")
		checks := []any{}
		if values, ok := inventory["checks"].([]any); ok {
			for _, check := range values {
				checks = append(checks, selectAccessFields(check, "name status observed_at freshness"))
			}
		}
		observed["checks"] = checks
		out["inventory"] = observed
	}
	return out
}

func safeAccessVM(value any) map[string]any {
	out := selectAccessFields(value, "id cluster_id host_id name role protected state freshness operation_id status usage detected_os")
	object, _ := value.(map[string]any)
	if spec, ok := object["spec"].(map[string]any); ok {
		out["spec"] = selectAccessFields(spec, "name description guest_os cpu memory boot autostart tags revision")
	}
	return out
}

// secretFields are removed at any depth from every configuration view: credential references,
// receipts, request IDs and handles, secret values and tokens, and a host's managed journal, which
// holds every resource of its cluster.
var secretFields = []string{"credential_ref", "credential_receipt", "credential_receipts", "credential_request_id", "credential_offers",
	"credentials", "secret", "password", "root_password", "ssh_private_key", "token", "manager_token", "enrollment_token", "handle",
	"ca_key_wrapped", "managed"}

// stripFields removes fields at any depth from a decoded JSON value, and every string naming a
// place or resource that foreign reports the account cannot read.
func stripFields(value any, fields []string, foreign func(string) bool) any {
	switch v := value.(type) {
	case map[string]any:
		for key, field := range v {
			if text, ok := field.(string); slices.Contains(fields, key) || ok && foreign(text) {
				delete(v, key)
				continue
			}
			v[key] = stripFields(field, fields, foreign)
		}
	case []any:
		out := v[:0]
		for _, item := range v {
			if text, ok := item.(string); !ok || !foreign(text) {
				out = append(out, stripFields(item, fields, foreign))
			}
		}
		return out
	}
	return value
}

// ownOutputPermissions return what the caller created or asked about (a site, an enrollment token,
// a probed host, Controller update state), not cluster configuration, so their responses pass as is.
var ownOutputPermissions = []string{"site.manage", "host.enroll", "controller.update", "controller.appliance", "backup.cancel"}

func (response *accessResponse) replay(w http.ResponseWriter) {
	maps.Copy(w.Header(), response.header)
	w.WriteHeader(cmp.Or(response.status, 200))
	w.Write(response.body.Bytes())
}

// scopedResponse projects a handler's response for an account without full access. Where the
// account reads configuration at the route's place (or applications, on an application route) it
// sees the handler's response minus secrets and foreign references, and real error text; list rows
// get that view row by row. Everything else keeps the summary projections and the masked error.
func (c *Controller) scopedResponse(w http.ResponseWriter, r *http.Request, access accountAccess, body []byte, next adminHandler, user, csrf string) {
	rule := routeRules[r.Pattern]
	// The route's view follows its first place; real error text needs config.read at every place it
	// names. A route with no place of its own needs config.read from a global entry.
	var site, cluster string
	configRead := true
	targets, ok := accessTargets(r, rule.resolve, body)
	if !ok {
		targets = nil
		configRead = access.allows("config.read", "", "")
	}
	for i, target := range targets {
		targetSite, targetCluster, _ := c.accessPlace(target)
		if i == 0 {
			site, cluster = targetSite, targetCluster
		}
		configRead = configRead && access.allows("config.read", targetSite, targetCluster)
	}
	// The add-host conflict names the site and host where the host is already enrolled.
	realErrors := configRead && r.Pattern != "POST /api/v1/sites/{id}/hosts"
	full := rule.resolve != resolveList && (access.allows("config.read", site, cluster) || strings.Contains(r.Pattern, "/apps") && access.allows("app.read", site, cluster))
	fields := secretFields
	if !access.allows("audit.read", site, cluster) {
		fields = append(slices.Clone(secretFields), "actor")
	}
	response := &accessResponse{w: w, header: make(http.Header), content: slices.Contains(contentRoutes, r.Pattern)}
	next(response, r, user, csrf)
	switch {
	case response.direct:
		return
	case response.oversized:
		fail(w, 500, "the Controller could not prepare this response")
		return
	case response.status < 400 && r.Pattern == "POST /api/v1/clusters/{id}/backup-restore/preview":
		response.replay(w)
		return
	case response.status >= 400 && realErrors, response.status < 400 && slices.Contains(ownOutputPermissions, rule.permission):
		response.replay(w)
		return
	case response.status >= 400:
		fail(w, response.status, "Request could not be completed; check the selected resource and contact an administrator if it persists.")
		return
	}
	var value any
	if json.Unmarshal(response.body.Bytes(), &value) != nil {
		fail(w, 500, "the Controller could not prepare this response")
		return
	}
	places, err := c.accessPlaces()
	if err != nil {
		fail(w, 500, "scope lookup failed")
		return
	}
	covered := func(id string) bool {
		place, ok := places[id]
		return ok && access.covers(place[0], place[1])
	}
	allowsAt := func(permission, id string) bool {
		place, ok := places[id]
		return ok && access.allows(permission, place[0], place[1])
	}
	rowFields := func(id string) []string { // a row's actor needs audit.read at the row's place
		if allowsAt("audit.read", id) {
			return secretFields
		}
		return append(slices.Clone(secretFields), "actor")
	}
	foreign := func(id string) bool {
		_, known := places[id]
		return known && !covered(id)
	}
	if r.Method == "POST" && strings.HasSuffix(r.Pattern, "/console") {
		write(w, response.status, value)
		return
	}
	if strings.HasSuffix(r.Pattern, "/backup-catalog") {
		// A repository may contain backups from other managed clusters. Their
		// recorded IDs belong to the point and must remain usable for restore.
		if !access.allows("backup.configure", site, cluster) {
			fields = append(slices.Clone(fields), "size_bytes", "restore_test", "restore_tested_at", "own_total", "own_latest_captured_at", "own_backup_times")
		}
		write(w, response.status, stripFields(value, fields, func(string) bool { return false }))
		return
	}
	if strings.HasSuffix(r.Pattern, "/backup-runs") {
		if !access.allows("restore.new", site, cluster) {
			fields = append(slices.Clone(fields), "advisories")
		}
		if !access.allows("backup.cancel", site, cluster) {
			fields = append(slices.Clone(fields), "cancel_host_id")
		}
	}
	if strings.HasSuffix(r.Pattern, "/backup-workloads") || strings.HasSuffix(r.Pattern, "/backup-activity") {
		// Workload names, times and results; error text and the repository are configuration, and
		// restore point counts, sizes and tests need backup.configure, as the backup catalog does.
		hidden := slices.Clone(fields)
		if !full {
			hidden = append(hidden, "error", "repository_id")
		}
		if !access.allows("backup.configure", site, cluster) {
			hidden = append(hidden, "points", "tested", "size_bytes", "never_tested", "restore_tested_at", "restore_failed", "workload_tested")
		}
		write(w, response.status, stripFields(value, hidden, foreign))
		return
	}
	if full {
		write(w, response.status, stripFields(value, fields, foreign))
		return
	}
	if r.Method != "GET" {
		out := selectAccessFields(value, "vm_id action snapshot_id repository_id")
		if object, ok := value.(map[string]any); ok {
			if operation, ok := object["operation"]; ok {
				out["operation"] = safeAccessOperation(operation)
			}
		}
		write(w, response.status, out)
		return
	}
	if r.Pattern == "GET /api/v1/clusters/{id}/protection-summary" || r.Pattern == "GET /api/v1/clusters/{id}/apps/usage" || strings.HasSuffix(r.Pattern, "/stats") {
		write(w, response.status, value)
		return
	}
	if r.Pattern == "GET /api/v1/hosts/{id}/hardware" { // serial numbers, device names and error text that carry them are configuration
		write(w, response.status, stripFields(value, []string{"serial", "board_serial", "by_id", "error"}, foreign))
		return
	}
	if strings.HasSuffix(r.Pattern, "/backup-runs") {
		out := selectAccessFields(value, "next_cursor generation total attention_count last_backup_run")
		items := []any{}
		if object, ok := value.(map[string]any); ok {
			if list, ok := object["items"].([]any); ok {
				for _, item := range list {
					if accessString(item, "cluster_id") != r.PathValue("id") {
						continue
					}
					safe := selectAccessFields(item, "operation_id kind cluster_id stage status created_at updated_at finished_at")
					if covered(accessString(item, "vm_id")) {
						safe["vm_id"] = accessString(item, "vm_id")
					}
					items = append(items, safe)
				}
			}
			// Every run on the master's page belongs to this cluster, so its validated samples are in scope.
			var page protocol.BackupRunPage
			if json.Unmarshal(response.body.Bytes(), &page) == nil && len(page.Progress) > 0 {
				for i, progress := range page.Progress {
					if places[progress.CancelHostID][1] != cluster || !access.allows("backup.cancel", site, cluster) {
						page.Progress[i].CancelHostID = ""
					}
				}
				out["progress"] = page.Progress
			}
		}
		out["items"] = items
		write(w, response.status, out)
		return
	}
	copyScopeHeaders := func() {
		for _, h := range []string{"X-Has-More", "X-Next-Cursor", "X-Operations-Has-More", "X-Operations-Next-Cursor"} {
			if v := response.header.Get(h); v != "" {
				w.Header().Set(h, v)
			}
		}
	}
	projectList := func(pattern string, items []any) []any {
		sites := map[string]bool{} // a site is listed for an entry on it or on any of its clusters
		for _, place := range places {
			if access.covers(place[0], place[1]) {
				sites[place[0]] = true
			}
		}
		out := []any{}
		for _, item := range items {
			id := accessString(item, "id")
			itemCluster := accessString(item, "cluster_id")
			switch pattern {
			case "GET /api/v1/sites":
				if sites[id] {
					out = append(out, selectAccessFields(item, "id name"))
				}
			case "GET /api/v1/clusters":
				if covered(id) {
					safe := selectAccessFields(item, "id site_id name master_host_id")
					if !covered(accessString(item, "master_host_id")) {
						safe["master_host_id"] = ""
					}
					out = append(out, safe)
				}
			case "GET /api/v1/hosts", "GET /api/v1/vms", "GET /api/v1/storage", "GET /api/v1/networks", "GET /api/v1/media":
				switch {
				case !covered(itemCluster):
				case pattern == "GET /api/v1/hosts":
					// Keep live progress without exposing the rest of Core's journal.
					host, _ := item.(map[string]any)
					inv, _ := host["inventory"].(map[string]any)
					managed, _ := inv["managed"].(map[string]any)
					if allowsAt("config.read", itemCluster) {
						stripFields(host, rowFields(itemCluster), foreign)
					} else {
						host = safeAccessHost(item)
						inv, _ = host["inventory"].(map[string]any)
					}
					if samples := managed["disk_migrations"]; samples != nil {
						inv["managed"] = map[string]any{"disk_migrations": stripFields(samples, nil, foreign)}
					}
					out = append(out, host)
				case allowsAt("config.read", itemCluster):
					out = append(out, stripFields(item, rowFields(itemCluster), foreign))
				default:
					safe := selectAccessFields(item, "id cluster_id host_id name operation_id status kind tombstone vlan mtu size_bytes")
					if pattern == "GET /api/v1/vms" {
						safe = safeAccessVM(item)
					}
					if !covered(accessString(item, "host_id")) {
						delete(safe, "host_id")
					}
					if !covered(accessString(item, "operation_id")) {
						delete(safe, "operation_id")
					}
					out = append(out, safe)
				}
			case "GET /api/v1/bonds":
				object, _ := item.(map[string]any)
				if bondCluster := accessString(object["bond"], "cluster_id"); allowsAt("network.manage", bondCluster) {
					out = append(out, stripFields(item, rowFields(bondCluster), foreign))
				}
			case "GET /api/v1/operations":
				// A task's view follows its host, whose ID the Controller chose; a client may choose a task ID.
				host := accessString(item, "host_id")
				switch {
				case !covered(host) || !covered(id):
				case allowsAt("config.read", host):
					out = append(out, stripFields(item, rowFields(host), foreign))
				default:
					out = append(out, safeAccessOperation(item))
				}
			case "GET /api/v1/audit":
				action, resource := accessString(item, "action"), accessString(item, "resource_id")
				switch {
				case strings.HasPrefix(action, "account.") || strings.HasPrefix(action, "token."):
				case access.allows("audit.read", "", ""): // a global auditor also sees events of removed resources
					out = append(out, stripFields(item, secretFields, foreign))
				case !covered(resource):
				case allowsAt("audit.read", resource):
					out = append(out, stripFields(item, secretFields, foreign))
				case scopedAuditAction(action):
					out = append(out, selectAccessFields(item, "id action resource_id created_at"))
				}
			case "GET /api/v1/vms/{id}/snapshots":
				out = append(out, selectAccessFields(item, "id vm_id name description origin status created_at updated_at"))
			case "GET /api/v1/clusters/{id}/backup-repositories":
				if itemCluster == r.PathValue("id") {
					out = append(out, selectAccessFields(item, "id cluster_id name kind created_at updated_at"))
				}
			case "GET /api/v1/clusters/{id}/backup-policies":
				if itemCluster == r.PathValue("id") {
					out = append(out, selectAccessFields(item, "id cluster_id name enabled paused capture_mode created_at updated_at"))
				}
			case "GET /api/v1/clusters/{id}/snapshot-policies":
				if itemCluster == r.PathValue("id") {
					// A VM moved to another cluster can still be named; foreign references are stripped.
					out = append(out, stripFields(selectAccessFields(item, "id cluster_id name enabled paused time_zone rule vm_ids keep revision next_dispatch_at last_dispatch_at created_at updated_at"), nil, foreign))
				}
			}
		}
		return out
	}
	if r.Pattern == "GET /api/v1/state" {
		object, ok := value.(map[string]any)
		if !ok {
			fail(w, 500, "the Controller could not prepare this response")
			return
		}
		asSlice := func(v any) []any { s, _ := v.([]any); return s }
		copyScopeHeaders()
		write(w, response.status, map[string]any{
			"sites":      projectList("GET /api/v1/sites", asSlice(object["sites"])),
			"clusters":   projectList("GET /api/v1/clusters", asSlice(object["clusters"])),
			"hosts":      projectList("GET /api/v1/hosts", asSlice(object["hosts"])),
			"vms":        projectList("GET /api/v1/vms", asSlice(object["vms"])),
			"storage":    projectList("GET /api/v1/storage", asSlice(object["storage"])),
			"networks":   projectList("GET /api/v1/networks", asSlice(object["networks"])),
			"media":      projectList("GET /api/v1/media", asSlice(object["media"])),
			"operations": projectList("GET /api/v1/operations", asSlice(object["operations"])),
		})
		return
	}
	list, ok := value.([]any)
	if !ok {
		fail(w, 500, "the Controller could not prepare this response")
		return
	}
	copyScopeHeaders()
	write(w, response.status, projectList(r.Pattern, list))
}

func scopedAuditAction(action string) bool {
	switch action {
	case "vm-create", "vm-update", "vm-delete", "vm-power", "console.open", "snapshot-create", "snapshot-delete", "snapshot-revert", "backup-now", "backup.cancel.request":
		return true
	}
	return false
}

// requireAccessTx rechecks, inside tx, that user may use permission in cluster at its current site.
func (c *Controller) requireAccessTx(w http.ResponseWriter, tx *sql.Tx, user, cluster, permission string) bool {
	access, err := readAccountAccess(tx, user)
	var site string
	if err == nil && !access.FullAccess {
		err = tx.QueryRow("SELECT site_id FROM clusters WHERE id=?", cluster).Scan(&site)
	}
	if err != nil && err != sql.ErrNoRows {
		fail(w, 500, "scope lookup failed")
		return false
	}
	if err != nil || access.Disabled || !access.allows(permission, site, cluster) {
		fail(w, 403, "operation is not authorized in this cluster")
		return false
	}
	return true
}
