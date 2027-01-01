// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// permission is one grantable right in the catalogue an account entry ticks.
type permission struct {
	ID          string   `json:"id"`
	Group       string   `json:"group"`
	Label       string   `json:"label"`
	Description string   `json:"description"`
	Scopes      []string `json:"scopes"` // subset of "global","site","cluster"
	Requires    []string `json:"requires"`
	Dangerous   bool     `json:"dangerous"`
}

// fullAccessOnly is the pseudo-permission of routes only a full-access account may call.
const fullAccessOnly = "full_access"

var (
	allScopes  = []string{"global", "site", "cluster"}
	siteScopes = []string{"global", "site"}
	globalOnly = []string{"global"}
)

// permissions is the catalogue in display order; a permission lists what it requires before itself.
var permissions = []permission{
	{ID: "inventory.read", Group: "Inventory", Label: "Read inventory", Description: "View sites, clusters, hosts, VMs, storage, networks, media, tasks, statistics, snapshot lists, backup summaries, S3 backup capacity, host hardware, snapshot policies and events. Every entry includes it.", Scopes: allScopes, Requires: []string{}},
	{ID: "config.read", Group: "Inventory", Label: "Read configuration", Description: "View full VM, storage and network configuration, cluster members and join candidates, HA state, update status, host network configuration, recovery state and real host errors.", Scopes: allScopes, Requires: []string{}},
	{ID: "vm.power", Group: "VMs", Label: "Power", Description: "Start, shut down and reboot VMs.", Scopes: allScopes, Requires: []string{}},
	{ID: "vm.power.force", Group: "VMs", Label: "Force power", Description: "Force VMs off and reset them.", Scopes: allScopes, Requires: []string{"vm.power"}, Dangerous: true},
	{ID: "vm.console", Group: "VMs", Label: "Console", Description: "Open VM consoles from a signed-in browser.", Scopes: allScopes, Requires: []string{}},
	{ID: "vm.media", Group: "VMs", Label: "Change media", Description: "Insert and eject VM media.", Scopes: allScopes, Requires: []string{}},
	{ID: "vm.create", Group: "VMs", Label: "Create", Description: "Create VMs.", Scopes: allScopes, Requires: []string{"config.read"}},
	{ID: "vm.edit", Group: "VMs", Label: "Edit", Description: "Change VM settings.", Scopes: allScopes, Requires: []string{"config.read"}},
	{ID: "vm.clone", Group: "VMs", Label: "Clone", Description: "Clone VMs and snapshots to new VMs.", Scopes: allScopes, Requires: []string{"config.read"}},
	{ID: "vm.migrate", Group: "VMs", Label: "Migrate", Description: "Migrate VMs and preview migrations. Moving a VM to another site needs it at both the source and the target cluster.", Scopes: allScopes, Requires: []string{"config.read"}},
	{ID: "vm.delete", Group: "VMs", Label: "Delete", Description: "Delete VMs, release retained disks and remove the source copy after a move to another site.", Scopes: allScopes, Requires: []string{"config.read"}, Dangerous: true},
	{ID: "snapshot.create", Group: "Snapshots", Label: "Create snapshots", Description: "Take snapshots and rename or describe them.", Scopes: allScopes, Requires: []string{}},
	{ID: "snapshot.revert", Group: "Snapshots", Label: "Revert snapshots", Description: "Revert VMs to snapshots and settle interrupted snapshot recovery.", Scopes: allScopes, Requires: []string{"snapshot.create"}, Dangerous: true},
	{ID: "snapshot.delete", Group: "Snapshots", Label: "Delete snapshots", Description: "Delete snapshots.", Scopes: allScopes, Requires: []string{"snapshot.create"}, Dangerous: true},
	{ID: "snapshot.policy", Group: "Snapshots", Label: "Snapshot policies", Description: "Create, change, pause and delete snapshot policies.", Scopes: allScopes, Requires: []string{"config.read"}},
	{ID: "backup.run", Group: "Backups", Label: "Back up now", Description: "Back up VMs and applications on demand. Backing up an application also needs Read applications.", Scopes: allScopes, Requires: []string{}},
	{ID: "backup.cancel", Group: "Backups", Label: "Stop backups", Description: "Stop active VM and application backups, including scheduled runs.", Scopes: allScopes, Requires: []string{}, Dangerous: true},
	{ID: "backup.configure", Group: "Backups", Label: "Configure backups", Description: "Create and test backup repositories; create, change, pause and run backup policies; read and refresh repository backup lists; browse repository files; protect backup points.", Scopes: allScopes, Requires: []string{"config.read"}},
	{ID: "backup.delete", Group: "Backups", Label: "Delete backups", Description: "Delete or unprotect selected backups from any cluster in a connected repository. Forget repositories, clean up orphaned backups and delete backup policies.", Scopes: allScopes, Requires: []string{"backup.configure"}, Dangerous: true},
	{ID: "restore.new", Group: "Restore", Label: "Restore as new", Description: "Browse restore points, preview and restore VMs as new, and recreate applications.", Scopes: allScopes, Requires: []string{"config.read"}},
	{ID: "restore.overwrite", Group: "Restore", Label: "Restore over existing", Description: "Restore backups over existing VMs and applications.", Scopes: allScopes, Requires: []string{"restore.new"}, Dangerous: true},
	{ID: "app.read", Group: "Apps", Label: "Read applications", Description: "View applications, the catalogue, logs, statistics, usage, backup folders and backup points.", Scopes: allScopes, Requires: []string{}},
	{ID: "app.operate", Group: "Apps", Label: "Operate applications", Description: "Start, stop, move and rebalance applications.", Scopes: allScopes, Requires: []string{"app.read"}},
	{ID: "app.manage", Group: "Apps", Label: "Manage applications", Description: "Install, reconfigure and reinstall applications, create custom app networks, turn applications on or off for hosts and refresh the catalogue.", Scopes: allScopes, Requires: []string{"app.operate"}},
	{ID: "app.delete", Group: "Apps", Label: "Remove applications", Description: "Remove applications and custom app networks.", Scopes: allScopes, Requires: []string{"app.manage"}, Dangerous: true},
	{ID: "app.console", Group: "Apps", Label: "Application shell", Description: "Open application container shells from a signed-in browser.", Scopes: allScopes, Requires: []string{"app.read"}, Dangerous: true},
	{ID: "app.files.read", Group: "Apps", Label: "Read application files", Description: "List, read and download application files.", Scopes: allScopes, Requires: []string{"app.read"}},
	{ID: "app.files.write", Group: "Apps", Label: "Change application files", Description: "Create folders, write, upload, rename, copy, move and delete application files.", Scopes: allScopes, Requires: []string{"app.files.read"}, Dangerous: true},
	{ID: "storage.manage", Group: "Storage", Label: "Manage storage", Description: "Register, change, recheck and discover storage, import VMs from it and browse its files.", Scopes: allScopes, Requires: []string{"config.read"}},
	{ID: "storage.delete", Group: "Storage", Label: "Delete storage", Description: "Detach storage, delete storage files and abandon iSCSI initialization.", Scopes: allScopes, Requires: []string{"storage.manage"}, Dangerous: true},
	{ID: "storage.erase", Group: "Storage", Label: "Erase disks", Description: "Provision and replace ZFS disks, replace host system disks and initialize iSCSI LUNs.", Scopes: allScopes, Requires: []string{"storage.manage"}, Dangerous: true},
	{ID: "storage.credentials", Group: "Storage", Label: "Storage credentials", Description: "Submit, list, inspect and retire storage and backup credentials, and sign in to a backup destination.", Scopes: allScopes, Requires: []string{"config.read"}, Dangerous: true},
	{ID: "network.manage", Group: "Networks", Label: "Manage networks", Description: "Create and change networks, map uplinks and transports, list, create and change bonds, and resume or cancel network operations.", Scopes: allScopes, Requires: []string{"config.read"}},
	{ID: "network.delete", Group: "Networks", Label: "Delete networks", Description: "Delete networks and bonds.", Scopes: allScopes, Requires: []string{"network.manage"}, Dangerous: true},
	{ID: "media.manage", Group: "Media", Label: "Manage media", Description: "Upload, download and delete ISO images.", Scopes: allScopes, Requires: []string{}},
	{ID: "host.maintenance", Group: "Hosts", Label: "Maintenance", Description: "Refresh host inventory, turn maintenance on and off, and evacuate hosts.", Scopes: allScopes, Requires: []string{"config.read"}},
	{ID: "host.network", Group: "Hosts", Label: "Host network", Description: "Stage, apply, confirm and cancel host network changes.", Scopes: allScopes, Requires: []string{"config.read"}, Dangerous: true},
	{ID: "host.power", Group: "Hosts", Label: "Power hosts", Description: "Reboot and shut down hosts, draining their workloads first unless forced.", Scopes: allScopes, Requires: []string{"config.read"}, Dangerous: true},
	{ID: "host.console", Group: "Hosts", Label: "Host console", Description: "Open host root consoles from a signed-in browser.", Scopes: allScopes, Requires: []string{}, Dangerous: true},
	{ID: "host.diagnostics", Group: "Hosts", Label: "Diagnostics", Description: "Read host and cluster operational logs, and create and fetch diagnostic bundles.", Scopes: allScopes, Requires: []string{"config.read"}},
	{ID: "host.enroll", Group: "Hosts", Label: "Enroll hosts", Description: "Create enrollment tokens, add hosts to sites and probe hosts.", Scopes: siteScopes, Requires: []string{}, Dangerous: true},
	{ID: "host.remove", Group: "Hosts", Label: "Remove hosts", Description: "Revoke and remove hosts.", Scopes: allScopes, Requires: []string{"config.read"}, Dangerous: true},
	{ID: "cluster.configure", Group: "Clusters", Label: "Configure clusters", Description: "Rename clusters and change HA settings. Moving a cluster to another site needs it at the cluster and the target site.", Scopes: allScopes, Requires: []string{"config.read"}},
	{ID: "tag.colour", Group: "Clusters", Label: "Tag colours", Description: "Set and clear tag colours.", Scopes: allScopes, Requires: []string{"config.read"}},
	{ID: "cluster.membership", Group: "Clusters", Label: "Cluster membership", Description: "Join and eject members, and change or cancel a master change.", Scopes: allScopes, Requires: []string{"config.read"}, Dangerous: true},
	{ID: "cluster.recovery", Group: "Clusters", Label: "Cluster recovery", Description: "Discover, check, run and cancel VM recovery, and check and promote a new master.", Scopes: allScopes, Requires: []string{"config.read"}, Dangerous: true},
	{ID: "cluster.handover", Group: "Clusters", Label: "Controller handover", Description: "Hand cluster members over to another Controller.", Scopes: allScopes, Requires: []string{"config.read"}, Dangerous: true},
	{ID: "cluster.delete", Group: "Clusters", Label: "Remove clusters", Description: "Remove clusters.", Scopes: allScopes, Requires: []string{"config.read"}, Dangerous: true},
	{ID: "ha.approve", Group: "Clusters", Label: "Approve HA", Description: "Decide HA approvals.", Scopes: allScopes, Requires: []string{"config.read"}, Dangerous: true},
	{ID: "updates.apply", Group: "Updates", Label: "Apply updates", Description: "View cluster update status, check for updates, start and control rollouts, and check, apply, activate, roll back and cancel host updates.", Scopes: allScopes, Requires: []string{"config.read"}},
	{ID: "updates.source", Group: "Updates", Label: "Update sources", Description: "Change host update settings and import, fetch or load update media.", Scopes: allScopes, Requires: []string{"updates.apply"}, Dangerous: true},
	{ID: "site.manage", Group: "Sites", Label: "Manage sites", Description: "Create sites from a global entry, and delete sites together with Remove clusters.", Scopes: siteScopes, Requires: []string{}},
	{ID: "audit.read", Group: "Audit", Label: "Read audit", Description: "View every event in scope, with its actor, credential and detail. From a global entry, also events of removed resources. Account and token events need full access.", Scopes: allScopes, Requires: []string{}},
	{ID: "controller.update", Group: "Controller", Label: "Update Controller", Description: "View Controller update status and update the Controller, including through a host update or a cluster rollout that replaces its image.", Scopes: globalOnly, Requires: []string{}, Dangerous: true},
	{ID: "controller.appliance", Group: "Controller", Label: "Controller VM", Description: "Adopt and bootstrap the Controller VM, and act on a protected Controller VM in addition to the action's own permission.", Scopes: globalOnly, Requires: []string{}, Dangerous: true},
	{ID: "api.tokens", Group: "Accounts", Label: "Own API tokens", Description: "Create, use and revoke your own API tokens. Counts from an entry at any scope; removing it stops the account's tokens.", Scopes: allScopes, Requires: []string{}},
}

func lookupPermission(id string) (permission, bool) {
	i := slices.IndexFunc(permissions, func(p permission) bool { return p.ID == id })
	if i < 0 {
		return permission{}, false
	}
	return permissions[i], true
}

func (c *Controller) permissionCatalogue(w http.ResponseWriter, r *http.Request, user, csrf string) {
	write(w, http.StatusOK, permissions)
}

// scopeResolver names how a route finds the cluster, site or global scope it acts on.
type scopeResolver int

const (
	resolveNone     scopeResolver = iota // any authenticated account (session, version, permissions)
	resolveList                          // collection read; rows filtered later
	resolveGlobal                        // needs the permission from a global entry
	resolveCluster                       // PathValue("id") is a cluster
	resolveVM                            // PathValue("id") is a VM -> vmPlacement
	resolveHost                          // PathValue("id") is a host -> active_cluster_hosts
	resolveResource                      // PathValue("id") in active_cluster_resources
	resolveBody                          // cluster_id, storage_id or site_id from the buffered JSON body or the query
	resolveSite                          // PathValue("id") is a site
	resolveDual                          // the path place and a second id the handler acts on (accessTargets); both must pass
	resolveAnyEntry                      // the permission held in any entry the account has; the route acts on no resource place
)

type routeRule struct {
	permission string // catalogue ID or fullAccessOnly
	resolve    scopeResolver
	operation  func(r *http.Request, body []byte) (string, bool) // optional: returns the permission for the sub-operation; false = refuse
	extra      []string                                          // additional permissions required in the same scope (e.g. app backup needs app.read)
}

// routeOperation gates a route that chooses its operation from a request field on that field's value.
// Any value not listed is refused.
type routeOperation struct {
	field   string // JSON body field, or the path value when inPath
	inPath  bool
	boolean bool // the body field is a JSON boolean, read as "true" or "false"; otherwise a string
	present bool // the body field reads "true" when its one key, in any case, is neither null nor false, else "false"
	perms   map[string]string
}

func (o routeOperation) permission(r *http.Request, body []byte) (string, bool) {
	value := r.PathValue(o.field)
	if o.present {
		// Read key by key: a map would keep only the last of two identical keys, while a handler
		// decoding into a bool ignores a later null, so a field named twice is refused.
		decoder := json.NewDecoder(bytes.NewReader(body))
		if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
			return "", false
		}
		value = "false"
		named := 0
		for decoder.More() {
			key, err := decoder.Token()
			var v json.RawMessage
			if err != nil || decoder.Decode(&v) != nil {
				return "", false
			}
			if name, _ := key.(string); strings.EqualFold(name, o.field) {
				named++
				if string(v) != "null" && string(v) != "false" {
					value = "true"
				}
			}
		}
		if named > 1 {
			return "", false
		}
	} else if !o.inPath {
		raw, ok := bodyField(body, o.field)
		if !ok {
			return "", false
		}
		switch v := raw.(type) {
		case string:
			if o.boolean {
				return "", false
			}
			value = v
		case bool:
			if !o.boolean {
				return "", false
			}
			value = strconv.FormatBool(v)
		default:
			return "", false
		}
	}
	p, ok := o.perms[value]
	return p, ok
}

// bodyField returns the value of the one key of the JSON object body that names field in any case.
// Handlers decode into structs, which match keys case-insensitively and keep the last duplicate,
// so a body naming the field more than once in any case is refused.
func bodyField(body []byte, field string) (any, bool) {
	var fields map[string]any
	if json.Unmarshal(body, &fields) != nil {
		return nil, false
	}
	var value any
	matches := 0
	for key, v := range fields {
		if strings.EqualFold(key, field) {
			value = v
			matches++
		}
	}
	return value, matches == 1
}

// routeOperations are attached to their routeRules entries by init.
var routeOperations = map[string]routeOperation{
	"POST /api/v1/clusters/{id}/backup-restore/preview": {field: "original_vm_id", present: true, perms: map[string]string{"false": "restore.new", "true": "restore.overwrite"}},
	"POST /api/v1/vms/{id}/power": {field: "action", perms: map[string]string{
		"start": "vm.power", "shutdown": "vm.power", "reboot": "vm.power",
		"force-stop": "vm.power.force", "force-reboot": "vm.power.force"}},
	"POST /api/v1/clusters/{id}/apps/{app_id}/files": {field: "operation", perms: map[string]string{
		"volumes": "app.files.read", "list": "app.files.read", "read": "app.files.read", "download": "app.files.read",
		"mkdir": "app.files.write", "write": "app.files.write", "upload": "app.files.write", "rename": "app.files.write",
		"copy": "app.files.write", "move": "app.files.write", "delete": "app.files.write"}},
	"POST /api/v1/storage/{id}/files": {field: "action", perms: map[string]string{
		"list": "storage.manage", "inspect": "storage.manage", "volumes": "storage.manage", "detached-disks": "storage.manage", "mkdir": "storage.manage",
		"delete": "storage.delete", "delete-volume": "storage.delete"}},
	"POST /api/v1/hosts/{id}/updates/{action}": {field: "action", inPath: true, perms: map[string]string{
		"check": "updates.apply", "apply": "updates.apply", "activate": "updates.apply", "rollback": "updates.apply", "cancel": "updates.apply",
		"settings": "updates.source", "import": "updates.source", "fetch": "updates.source", "media": "updates.source"}},
	"POST /api/v1/clusters/{id}/updates/rollouts/{rollout_id}/control": {field: "action", perms: map[string]string{
		"pause": "updates.apply", "resume": "updates.apply", "abort": "updates.apply", "rollback_host": "updates.apply"}},
	// Settling an interrupted snapshot delete while importing VMs decides their disk state.
	"POST /api/v1/storage/{id}/import-vms": {field: "snapshot_settlements", present: true, perms: map[string]string{
		"false": "storage.manage", "true": "snapshot.revert"}},
	// Recreating an application over the data kept at its removal overwrites that data.
	"POST /api/v1/clusters/{id}/app-restore-recreate": {field: "confirm_replace_data", present: true, perms: map[string]string{
		"false": "restore.new", "true": "restore.overwrite"}},
	// Initializing an iSCSI LUN while registering it erases the LUN.
	"POST /api/v1/storage": {field: "initialization", present: true, perms: map[string]string{
		"false": "storage.manage", "true": "storage.erase"}},
	"POST /api/v1/clusters/{id}/backup-protect": {field: "protected", boolean: true, perms: map[string]string{
		"true": "backup.configure", "false": "backup.delete"}},
}

func init() {
	for pattern, operation := range routeOperations {
		rule := routeRules[pattern]
		rule.operation = operation.permission
		routeRules[pattern] = rule
	}
}

// routeRules maps every user route, keyed by its registered pattern, to the permission it needs and
// where that permission must be held. Agent routes authenticate hosts, not accounts, and are absent.
//
// Routes with no catalogue row are full access only:
//   - account management (GET/POST /accounts, PUT/DELETE /accounts/{username}).
//
// accessTargets in access_scope.go names the body, query and path fields each resolveBody and resolveDual
// route reads. Protected Controller VMs are refused in code, not here: they additionally need
// controller.appliance.
var routeRules = map[string]routeRule{
	"POST /api/v1/session":               {resolve: resolveNone},
	"GET /api/v1/session":                {resolve: resolveNone},
	"DELETE /api/v1/session":             {resolve: resolveNone},
	"GET /api/v1/controller/version":     {resolve: resolveNone},
	"GET /api/v1/permissions":            {resolve: resolveNone},
	"GET /api/v1/accounts":               {permission: fullAccessOnly, resolve: resolveGlobal},
	"POST /api/v1/accounts":              {permission: fullAccessOnly, resolve: resolveGlobal},
	"PUT /api/v1/accounts/{username}":    {permission: fullAccessOnly, resolve: resolveGlobal},
	"DELETE /api/v1/accounts/{username}": {permission: fullAccessOnly, resolve: resolveGlobal},
	// Another account's tokens also need full access; the token handlers check it.
	"GET /api/v1/accounts/{username}/tokens":         {permission: "api.tokens", resolve: resolveAnyEntry},
	"POST /api/v1/accounts/{username}/tokens":        {permission: "api.tokens", resolve: resolveAnyEntry},
	"DELETE /api/v1/accounts/{username}/tokens/{id}": {permission: "api.tokens", resolve: resolveAnyEntry},

	"GET /api/v1/sites":              {permission: "inventory.read", resolve: resolveList},
	"POST /api/v1/sites":             {permission: "site.manage", resolve: resolveGlobal},
	"DELETE /api/v1/sites/{id}":      {permission: "site.manage", resolve: resolveSite, extra: []string{"cluster.delete"}}, // it removes the site's clusters
	"POST /api/v1/sites/{id}/hosts":  {permission: "host.enroll", resolve: resolveSite},
	"POST /api/v1/enrollment-tokens": {permission: "host.enroll", resolve: resolveBody},
	"POST /api/v1/hosts/probe":       {permission: "host.enroll", resolve: resolveAnyEntry},

	"GET /api/v1/clusters":                                             {permission: "inventory.read", resolve: resolveList},
	"PUT /api/v1/clusters/{id}/name":                                   {permission: "cluster.configure", resolve: resolveCluster},
	"PUT /api/v1/clusters/{id}/tag-colours/{tag}":                      {permission: "tag.colour", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/ha":                                     {permission: "config.read", resolve: resolveCluster},
	"PUT /api/v1/clusters/{id}/ha":                                     {permission: "cluster.configure", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/ha/approvals/{approval_id}":            {permission: "ha.approve", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/members":                                {permission: "config.read", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/members":                               {permission: "cluster.membership", resolve: resolveDual},
	"GET /api/v1/clusters/{id}/join-candidates":                        {permission: "config.read", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/members/{host_id}/maintenance":         {permission: "host.maintenance", resolve: resolveDual},
	"POST /api/v1/clusters/{id}/members/{host_id}/evacuation":          {permission: "host.maintenance", resolve: resolveDual},
	"POST /api/v1/clusters/{id}/members/{host_id}/power":               {permission: "host.power", resolve: resolveDual},
	"POST /api/v1/clusters/{id}/members/{host_id}/evacuation/preview":  {permission: "host.maintenance", resolve: resolveDual},
	"DELETE /api/v1/clusters/{id}/members/{host_id}":                   {permission: "cluster.membership", resolve: resolveDual},
	"POST /api/v1/clusters/{id}/master":                                {permission: "cluster.membership", resolve: resolveDual},
	"POST /api/v1/clusters/{id}/master/cancel":                         {permission: "cluster.membership", resolve: resolveDual},
	"POST /api/v1/clusters/{id}/master/promote/preflight":              {permission: "cluster.recovery", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/master/promote":                        {permission: "cluster.recovery", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/controller-handover":                   {permission: "cluster.handover", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/recovery":                               {permission: "config.read", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/recovery/discover":                     {permission: "cluster.recovery", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/recovery/preflight":                    {permission: "cluster.recovery", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/recovery":                              {permission: "cluster.recovery", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/recovery/cancel":                       {permission: "cluster.recovery", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/updates":                                {permission: "updates.apply", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/updates/check":                         {permission: "updates.apply", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/updates/rollouts":                      {permission: "updates.apply", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/updates/rollouts/{rollout_id}/control": {permission: "updates.apply", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/operations":                             {permission: "host.diagnostics", resolve: resolveCluster},
	"DELETE /api/v1/clusters/{id}":                                     {permission: "cluster.delete", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/site":                                  {permission: "cluster.configure", resolve: resolveDual},

	"GET /api/v1/clusters/{id}/apps/usage":                                                {permission: "inventory.read", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/apps":                                                      {permission: "app.read", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/apps":                                                     {permission: "app.manage", resolve: resolveCluster},
	"PUT /api/v1/clusters/{id}/apps/hosts/{host_id}":                                      {permission: "app.manage", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/apps/catalogue":                                            {permission: "app.read", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/apps/catalogue/refresh":                                   {permission: "app.manage", resolve: resolveCluster},
	"PUT /api/v1/clusters/{id}/apps/registries/{server}":                                  {permission: "app.manage", resolve: resolveCluster},
	"DELETE /api/v1/clusters/{id}/apps/registries/{server}":                               {permission: "app.manage", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/apps/swarm-networks":                                      {permission: "app.manage", resolve: resolveCluster},
	"DELETE /api/v1/clusters/{id}/apps/swarm-networks/{network_id}":                       {permission: "app.delete", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/apps/catalogue/logos/{catalogue_id}/{app_id}":              {permission: "app.read", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/apps/catalogue/{catalogue_id}/{app_id}/screenshots/{file}": {permission: "app.read", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/apps/describe":                                            {permission: "app.read", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/apps/backup-point":                                        {permission: "app.read", resolve: resolveCluster},
	"PATCH /api/v1/clusters/{id}/apps/{app_id}":                                           {permission: "app.manage", resolve: resolveCluster},
	"DELETE /api/v1/clusters/{id}/apps/{app_id}":                                          {permission: "app.delete", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/apps/{app_id}/power":                                      {permission: "app.operate", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/apps/{app_id}/move":                                       {permission: "app.operate", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/apps/{app_id}/rebalance":                                  {permission: "app.operate", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/apps/{app_id}/reinstall":                                  {permission: "app.manage", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/apps/{app_id}/logs":                                        {permission: "app.read", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/apps/{app_id}/logs/follow":                                {permission: "app.read", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/apps/{app_id}/logs/follow/{ticket}":                        {permission: "app.read", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/apps/{app_id}/files":                                      {permission: "app.files.read", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/apps/{app_id}/backup-folders":                              {permission: "app.read", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/apps/{app_id}/backup":                                     {permission: "backup.run", resolve: resolveCluster, extra: []string{"app.read"}},
	"POST /api/v1/clusters/{id}/apps/{app_id}/console":                                    {permission: "app.console", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/apps/{app_id}/console/{ticket}":                            {permission: "app.console", resolve: resolveCluster},

	"GET /api/v1/clusters/{id}/backup-repositories":                                        {permission: "inventory.read", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/backup-repositories":                                       {permission: "backup.configure", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/backup-repositories/{repo_id}/test":                        {permission: "backup.configure", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/backup-repositories/{repo_id}/forget":                      {permission: "backup.delete", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/backup-repositories/{repo_id}/refresh":                     {permission: "backup.configure", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/backup-repositories/{repo_id}/orphans":                      {permission: "backup.delete", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/backup-repositories/{repo_id}/orphan-cleanups":             {permission: "backup.delete", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/backup-repositories/{repo_id}/orphan-cleanups/{request_id}": {permission: "backup.delete", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/backup-repositories/{repo_id}/files":                        {permission: "backup.configure", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/backup-catalog":                                             {permission: "backup.configure", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/protection-summary":                                         {permission: "inventory.read", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/backup-runs":                                                {permission: "inventory.read", resolve: resolveCluster},
	"POST /api/v1/hosts/{id}/backup-runs/{operation_id}/cancel":                            {permission: "backup.cancel", resolve: resolveHost},
	"GET /api/v1/clusters/{id}/backup-workloads":                                           {permission: "inventory.read", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/backup-activity":                                            {permission: "inventory.read", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/backup-policies":                                            {permission: "inventory.read", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/backup-policies":                                           {permission: "backup.configure", resolve: resolveCluster},
	"PUT /api/v1/clusters/{id}/backup-policies/{policy_id}":                                {permission: "backup.configure", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/backup-policies/{policy_id}/pause":                         {permission: "backup.configure", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/backup-policies/{policy_id}/run-now":                       {permission: "backup.configure", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/backup-policies/{policy_id}/delete":                        {permission: "backup.delete", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/backup-protect":                                            {permission: "backup.configure", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/backup-sign-ins":                                           {permission: "backup.configure", resolve: resolveCluster, extra: []string{"storage.credentials"}},
	"GET /api/v1/clusters/{id}/backup-sign-ins/{request_id}":                               {permission: "backup.configure", resolve: resolveCluster, extra: []string{"storage.credentials"}},
	"POST /api/v1/clusters/{id}/backup-sign-ins/{request_id}/complete":                     {permission: "backup.configure", resolve: resolveCluster, extra: []string{"storage.credentials"}},
	"POST /api/v1/clusters/{id}/backup-sign-ins/{request_id}/cancel":                       {permission: "backup.configure", resolve: resolveCluster, extra: []string{"storage.credentials"}},
	"POST /api/v1/clusters/{id}/backup-restore/preview":                                    {permission: "restore.new", resolve: resolveDual},
	"POST /api/v1/clusters/{id}/backup-restore":                                            {permission: "restore.new", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/backup-restore-replace":                                    {permission: "restore.overwrite", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/app-restore-recreate":                                      {permission: "restore.new", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/app-restore-replace":                                       {permission: "restore.overwrite", resolve: resolveCluster},
	"GET /api/v1/clusters/{id}/snapshot-policies":                                          {permission: "inventory.read", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/snapshot-policies":                                         {permission: "snapshot.policy", resolve: resolveCluster},
	"PUT /api/v1/clusters/{id}/snapshot-policies/{policy_id}":                              {permission: "snapshot.policy", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/snapshot-policies/{policy_id}/pause":                       {permission: "snapshot.policy", resolve: resolveCluster},
	"POST /api/v1/clusters/{id}/snapshot-policies/{policy_id}/delete":                      {permission: "snapshot.policy", resolve: resolveCluster},

	"GET /api/v1/hosts":                                  {permission: "inventory.read", resolve: resolveList},
	"GET /api/v1/hosts/{id}/network":                     {permission: "config.read", resolve: resolveHost},
	"POST /api/v1/hosts/{id}/network":                    {permission: "host.network", resolve: resolveHost},
	"POST /api/v1/hosts/{id}/console":                    {permission: "host.console", resolve: resolveHost},
	"GET /api/v1/hosts/{id}/console/{ticket}":            {permission: "host.console", resolve: resolveHost},
	"GET /api/v1/hosts/{id}/stats":                       {permission: "inventory.read", resolve: resolveHost},
	"GET /api/v1/hosts/{id}/hardware":                    {permission: "inventory.read", resolve: resolveHost},
	"GET /api/v1/hosts/{id}/apps/usage":                  {permission: "app.read", resolve: resolveHost},
	"GET /api/v1/hosts/{id}/apps/processes":              {permission: "app.console", resolve: resolveHost}, // command lines can carry secrets
	"GET /api/v1/hosts/{id}/apps/{app_id}/stats":         {permission: "app.read", resolve: resolveHost},
	"GET /api/v1/hosts/{id}/updates":                     {permission: "config.read", resolve: resolveHost},
	"POST /api/v1/hosts/{id}/updates/{action}":           {permission: "updates.apply", resolve: resolveHost},
	"POST /api/v1/hosts/{id}/system-disk":                {permission: "storage.erase", resolve: resolveHost},
	"POST /api/v1/hosts/{id}/operations":                 {permission: "host.maintenance", resolve: resolveHost},
	"GET /api/v1/hosts/{id}/operations":                  {permission: "host.diagnostics", resolve: resolveHost},
	"POST /api/v1/hosts/{id}/diagnostics":                {permission: "host.diagnostics", resolve: resolveHost},
	"GET /api/v1/hosts/{id}/diagnostics/{diagnostic_id}": {permission: "host.diagnostics", resolve: resolveHost},
	"POST /api/v1/hosts/{id}/revoke":                     {permission: "host.remove", resolve: resolveHost},
	"DELETE /api/v1/hosts/{id}":                          {permission: "host.remove", resolve: resolveHost},

	"GET /api/v1/vms":                                      {permission: "inventory.read", resolve: resolveList},
	"POST /api/v1/vms":                                     {permission: "vm.create", resolve: resolveBody},
	"PUT /api/v1/vms/{id}":                                 {permission: "vm.edit", resolve: resolveVM},
	"DELETE /api/v1/vms/{id}":                              {permission: "vm.delete", resolve: resolveVM},
	"POST /api/v1/vms/{id}/release-retained":               {permission: "vm.delete", resolve: resolveVM},
	"POST /api/v1/vms/{id}/disks/detach":                   {permission: "vm.edit", resolve: resolveVM},
	"POST /api/v1/vms/{id}/disks/attach":                   {permission: "vm.edit", resolve: resolveDual, extra: []string{"storage.manage"}},
	"POST /api/v1/vms/{id}/disks/migrate":                  {permission: "vm.edit", resolve: resolveDual, extra: []string{"storage.manage"}},
	"POST /api/v1/vms/{id}/power":                          {permission: "vm.power", resolve: resolveVM},
	"POST /api/v1/vms/{id}/media":                          {permission: "vm.media", resolve: resolveVM},
	"POST /api/v1/vms/{id}/console":                        {permission: "vm.console", resolve: resolveVM},
	"GET /api/v1/vms/{id}/console/{ticket}":                {permission: "vm.console", resolve: resolveVM},
	"GET /api/v1/vms/{id}/stats":                           {permission: "inventory.read", resolve: resolveVM},
	"POST /api/v1/vms/{id}/clone":                          {permission: "vm.clone", resolve: resolveVM},
	"POST /api/v1/vms/{id}/migrate":                        {permission: "vm.migrate", resolve: resolveDual},
	"POST /api/v1/vms/{id}/migrate-preview":                {permission: "vm.migrate", resolve: resolveDual},
	"POST /api/v1/vms/{id}/migrate-preflight":              {permission: "vm.migrate", resolve: resolveVM},
	"POST /api/v1/vms/{id}/cross-site/preflight":           {permission: "vm.migrate", resolve: resolveDual},
	"POST /api/v1/vms/{id}/cross-site/migrate":             {permission: "vm.migrate", resolve: resolveDual},
	"POST /api/v1/vms/{id}/cross-site/cancel":              {permission: "vm.migrate", resolve: resolveDual},
	"POST /api/v1/vms/{id}/cross-site/remove-source-copy":  {permission: "vm.delete", resolve: resolveDual},
	"POST /api/v1/vms/{id}/backup":                         {permission: "backup.run", resolve: resolveVM},
	backupCapacityRoute:                                    {permission: "inventory.read", resolve: resolveVM},
	"GET /api/v1/vms/{id}/snapshots":                       {permission: "inventory.read", resolve: resolveVM},
	"POST /api/v1/vms/{id}/snapshots":                      {permission: "snapshot.create", resolve: resolveVM},
	"PATCH /api/v1/vms/{id}/snapshots/{snapshot_id}":       {permission: "snapshot.create", resolve: resolveVM},
	"POST /api/v1/vms/{id}/snapshots/{snapshot_id}/revert": {permission: "snapshot.revert", resolve: resolveVM},
	"POST /api/v1/vms/{id}/snapshots/{snapshot_id}/delete": {permission: "snapshot.delete", resolve: resolveVM},
	"POST /api/v1/vms/{id}/snapshots/delete":               {permission: "snapshot.delete", resolve: resolveVM},
	"POST /api/v1/vms/{id}/snapshots/{snapshot_id}/clone":  {permission: "vm.clone", resolve: resolveVM},
	"POST /api/v1/vms/{id}/snapshot-recovery/settle":       {permission: "snapshot.revert", resolve: resolveVM},

	"GET /api/v1/storage":                               {permission: "inventory.read", resolve: resolveList},
	"POST /api/v1/storage":                              {permission: "storage.manage", resolve: resolveBody},
	"POST /api/v1/storage/discover":                     {permission: "storage.manage", resolve: resolveBody},
	"POST /api/v1/storage/zfs/provision":                {permission: "storage.erase", resolve: resolveBody},
	"POST /api/v1/storage/zfs/replace":                  {permission: "storage.erase", resolve: resolveBody},
	"POST /api/v1/storage/abandon-initialization":       {permission: "storage.delete", resolve: resolveBody},
	"POST /api/v1/storage/{id}/update":                  {permission: "storage.manage", resolve: resolveResource},
	"POST /api/v1/storage/{id}/recheck":                 {permission: "storage.manage", resolve: resolveResource},
	"POST /api/v1/storage/{id}/import-vms":              {permission: "storage.manage", resolve: resolveResource, extra: []string{"storage.manage"}}, // a settlement adds snapshot.revert
	"POST /api/v1/storage/{id}/files":                   {permission: "storage.manage", resolve: resolveResource},
	"POST /api/v1/storage/{id}/detach":                  {permission: "storage.delete", resolve: resolveResource},
	"POST /api/v1/storage/credentials":                  {permission: "storage.credentials", resolve: resolveBody},
	"GET /api/v1/storage/credentials":                   {permission: "storage.credentials", resolve: resolveBody},
	"GET /api/v1/storage/credentials/{request_id}":      {permission: "storage.credentials", resolve: resolveBody},
	"POST /api/v1/storage/credentials/{receipt}/retire": {permission: "storage.credentials", resolve: resolveBody},

	"GET /api/v1/networks":                                            {permission: "inventory.read", resolve: resolveList},
	"POST /api/v1/networks":                                           {permission: "network.manage", resolve: resolveBody},
	"PATCH /api/v1/networks/{id}":                                     {permission: "network.manage", resolve: resolveResource},
	"DELETE /api/v1/networks/{id}":                                    {permission: "network.delete", resolve: resolveResource},
	"PUT /api/v1/networks/{id}/host-uplinks/{host_id}":                {permission: "network.manage", resolve: resolveDual},
	"PUT /api/v1/networks/{id}/host-transports/{host_id}":             {permission: "network.manage", resolve: resolveDual},
	"GET /api/v1/bonds":                                               {permission: "network.manage", resolve: resolveList},
	"POST /api/v1/bonds":                                              {permission: "network.manage", resolve: resolveBody},
	"PATCH /api/v1/bonds/{id}":                                        {permission: "network.manage", resolve: resolveBody},
	"DELETE /api/v1/bonds/{id}":                                       {permission: "network.delete", resolve: resolveBody},
	"POST /api/v1/network-operations/{parent_operation_id}/transport": {permission: "network.manage", resolve: resolveBody},
	"POST /api/v1/network-operations/{parent_operation_id}/cancel":    {permission: "network.manage", resolve: resolveBody},

	"GET /api/v1/media":           {permission: "inventory.read", resolve: resolveList},
	"POST /api/v1/media":          {permission: "media.manage", resolve: resolveBody},
	"POST /api/v1/media/download": {permission: "media.manage", resolve: resolveBody},
	"DELETE /api/v1/media/{id}":   {permission: "media.manage", resolve: resolveResource},

	"GET /api/v1/operations":                   {permission: "inventory.read", resolve: resolveList},
	"GET /api/v1/audit":                        {permission: "inventory.read", resolve: resolveList},
	"GET /api/v1/state":                        {permission: "inventory.read", resolve: resolveList},
	"GET /api/v1/events":                       {permission: "inventory.read", resolve: resolveAnyEntry},
	"GET /api/v1/controller/updates":           {permission: "controller.update", resolve: resolveGlobal},
	"POST /api/v1/controller/updates/{action}": {permission: "controller.update", resolve: resolveGlobal},
	"POST /api/v1/appliances/adopt":            {permission: "controller.appliance", resolve: resolveGlobal},
	"POST /api/v1/appliances/bootstrap":        {permission: "controller.appliance", resolve: resolveGlobal},
}

// routePermissions lists every permission the route can require, for the OpenAPI x-permissions field.
func routePermissions(pattern string) []string {
	rule, ok := routeRules[pattern]
	if !ok || rule.resolve == resolveNone {
		return nil
	}
	out := []string{rule.permission}
	if pattern == "GET /api/v1/clusters/{id}/backup-catalog" {
		out = append(out, "restore.new")
	}
	for _, p := range rule.extra {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	var chosen []string
	for _, p := range routeOperations[pattern].perms {
		if !slices.Contains(out, p) && !slices.Contains(chosen, p) {
			chosen = append(chosen, p)
		}
	}
	slices.Sort(chosen)
	return append(out, chosen...)
}
