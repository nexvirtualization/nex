// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"cmp"
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	_ "github.com/mattn/go-sqlite3"
	"github.com/nexvirtualization/nex/internal/controllerbundle"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/version"
	"github.com/nexvirtualization/nex/internal/websecurity"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Config struct {
	DataDir, Username, Password, UIPath, DocsPath, SourcePath string
	// ServerCertPEM is the HTTPS certificate this Controller serves; add-host pushes it
	// to the host as the trust for its Controller connection (not the host-identity CA).
	ServerCertPEM string
	StaleAfter    time.Duration
	AlertDebounce time.Duration
	// Bundle is set when this Controller was installed from the bundle (install.conf); it then updates through
	// the root helper instead of a host. BundleUpdateDir is the helper's status directory (default
	// controllerbundle.UpdateDir).
	Bundle          *controllerbundle.InstallConfig
	BundleUpdateDir string
}
type Controller struct {
	db              *sql.DB
	readDB          *sql.DB
	cfg             Config
	mediaMu         sync.Mutex
	mu              sync.Mutex
	hostUsage       map[string]*protocol.CurrentUsage
	seen            map[string]time.Time
	membershipSeen  map[string]time.Time // authenticated master membership report receipts
	ca              *authority
	lock            *os.File
	loginGate       websecurity.LoginGate
	observed        map[string]observationReceipt
	credentials     *credentialBroker
	consoles        consoleHub
	stats           statsHub // transient host stats channels
	wakes           wakeHub  // transient notices that work is waiting for a host
	clusterJoinOnce sync.Once
	clusterJoins    clusterJoinBroker // transient cluster-join invitation round-trips
	joinScrubbed    time.Time         // guarded by mu: last periodic cluster-join invitation scrub
	bundleMu        sync.Mutex        // serializes bundle update requests with status reads
	accessMu        sync.RWMutex
	invCache        inventoryCache
	eventsHub       eventHub
	catalogues      catalogueCache
	protection      protectionCache
	protectionTTL   time.Duration
	stop            chan struct{}
	stopped         chan struct{}
	stopCtx         context.Context
	stopCancel      context.CancelFunc
	bgWG            sync.WaitGroup
}

func Open(cfg Config) (*Controller, error) {
	if cfg.AlertDebounce <= 0 {
		cfg.AlertDebounce = 5 * time.Second
	}
	if cfg.StaleAfter <= 0 {
		cfg.StaleAfter = 30 * time.Second
	}
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(cfg.DataDir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("data directory must be a private real directory (0700)")
	}
	for _, name := range []string{"controller.db", "controller.db-wal", "controller.db-shm", "host-ca.pem", "host-ca-key.pem", "controller.lock"} {
		if info, e := os.Lstat(filepath.Join(cfg.DataDir, name)); e == nil && (!info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0) {
			return nil, errors.New("controller state must be regular private files")
		}
	}
	lock, err := os.OpenFile(filepath.Join(cfg.DataDir, "controller.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("another controller owns this data directory")
	}
	success := false
	defer func() {
		if !success {
			lock.Close()
		}
	}()
	dbfile, err := os.OpenFile(filepath.Join(cfg.DataDir, "controller.db"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	dbfile.Close()
	db, err := sql.Open("sqlite3", filepath.Join(cfg.DataDir, "controller.db")+"?_foreign_keys=on&_busy_timeout=5000&_journal_mode=WAL&_secure_delete=on")
	if err != nil {
		return nil, err
	}
	defer func() {
		if !success {
			db.Close()
		}
	}()
	db.SetMaxOpenConns(1)
	readDB, err := sql.Open("sqlite3", filepath.Join(cfg.DataDir, "controller.db")+"?_foreign_keys=on&_busy_timeout=5000&_journal_mode=WAL&_query_only=on")
	if err != nil {
		return nil, err
	}
	defer func() {
		if !success {
			readDB.Close()
		}
	}()
	readDB.SetMaxOpenConns(16)
	readDB.SetMaxIdleConns(8)
	var schemaExists int
	if err = db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='schema_version'").Scan(&schemaExists); err != nil {
		return nil, err
	}
	if schemaExists > 0 {
		var count, version int
		if err = db.QueryRow("SELECT count(*),coalesce(min(version),0) FROM schema_version").Scan(&count, &version); err != nil || count != 1 || version != 3 {
			return nil, errors.New("unsupported database schema version")
		}
	}

	stopCtx, stopCancel := context.WithCancel(context.Background())
	c := &Controller{db: db, readDB: readDB, cfg: cfg, seen: map[string]time.Time{}, hostUsage: map[string]*protocol.CurrentUsage{}, membershipSeen: map[string]time.Time{}, lock: lock, observed: map[string]observationReceipt{}, credentials: newCredentialBroker(), protectionTTL: 15 * time.Second, stop: make(chan struct{}), stopped: make(chan struct{}), stopCtx: stopCtx, stopCancel: stopCancel}
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS schema_version(version INTEGER NOT NULL); INSERT INTO schema_version SELECT 3 WHERE NOT EXISTS(SELECT 1 FROM schema_version);
 CREATE TABLE IF NOT EXISTS admins(username TEXT PRIMARY KEY,salt TEXT NOT NULL,password TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,username TEXT NOT NULL,csrf TEXT NOT NULL,expires INTEGER NOT NULL,idle_expires INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS sites(id TEXT PRIMARY KEY,name TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS clusters(id TEXT PRIMARY KEY,site_id TEXT NOT NULL REFERENCES sites(id),name TEXT NOT NULL,master_host_id TEXT NOT NULL DEFAULT '',membership TEXT);
 CREATE TABLE IF NOT EXISTS hosts(id TEXT PRIMARY KEY,cluster_id TEXT NOT NULL REFERENCES clusters(id),hostname TEXT NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,last_seen TEXT,inventory TEXT,sequence INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY,site_id TEXT NOT NULL REFERENCES sites(id),host_id TEXT,expires INTEGER NOT NULL,csr TEXT,response TEXT);
 CREATE TABLE IF NOT EXISTS certificates(serial TEXT PRIMARY KEY,host_id TEXT NOT NULL REFERENCES hosts(id),csr TEXT NOT NULL,pem TEXT NOT NULL,expires INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY,host_id TEXT NOT NULL REFERENCES hosts(id),kind TEXT NOT NULL,request_id TEXT NOT NULL UNIQUE,status TEXT NOT NULL,error TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL,updated_at TEXT NOT NULL,actor TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,actor TEXT NOT NULL,action TEXT NOT NULL,resource_id TEXT NOT NULL,created_at TEXT NOT NULL,detail TEXT NOT NULL DEFAULT '',credential TEXT NOT NULL DEFAULT '');
 CREATE TABLE IF NOT EXISTS appliance_bootstraps(request_id TEXT PRIMARY KEY,site_name TEXT NOT NULL,token_hash TEXT NOT NULL UNIQUE,site_id TEXT NOT NULL REFERENCES sites(id));
 CREATE TABLE IF NOT EXISTS appliances(id TEXT PRIMARY KEY,cluster_id TEXT NOT NULL REFERENCES clusters(id),host_id TEXT NOT NULL REFERENCES hosts(id),name TEXT NOT NULL,request_id TEXT NOT NULL UNIQUE);
 CREATE TABLE IF NOT EXISTS health_states(resource_id TEXT PRIMARY KEY,status TEXT NOT NULL,detail TEXT NOT NULL);`)
	if err != nil {
		db.Close()
		return nil, err
	}
	var n int
	if err = db.QueryRow("SELECT count(*) FROM admins").Scan(&n); err != nil {
		return nil, err
	}
	if n == 0 {
		if !websecurity.ValidNewPassword(cfg.Password) || !nameValid(cfg.Username) {
			return nil, errors.New("first start requires administrator username and a nonempty password (maximum 1024 UTF-8 bytes; no NUL or line breaks)")
		}
		salt := random()
		hash, _ := pbkdf2.Key(sha256.New, cfg.Password, []byte(salt), 600000, 32)
		_, err = db.Exec("INSERT INTO admins VALUES(?,?,?)", cfg.Username, salt, hex.EncodeToString(hash))
		if err != nil {
			return nil, err
		}
	}
	c.ca, err = loadAuthority(cfg.DataDir)
	if err != nil {
		db.Close()
		return nil, err
	}
	if err = c.initManaged(); err != nil {
		return nil, err
	}
	if err = c.initAccess(); err != nil {
		return nil, err
	}
	if _, err = db.Exec(`CREATE INDEX IF NOT EXISTS idx_operations_created_at ON operations(created_at DESC);
 CREATE INDEX IF NOT EXISTS idx_operations_created_at_norm ON operations(` + sqlNormUTC("created_at") + ` DESC, id DESC);
 CREATE INDEX IF NOT EXISTS idx_operations_updated_at ON operations(updated_at DESC);
 CREATE INDEX IF NOT EXISTS idx_operations_updated_at_norm ON operations(` + sqlNormUTC("updated_at") + ` DESC);
 CREATE INDEX IF NOT EXISTS idx_operations_host_status ON operations(host_id, status);
 CREATE INDEX IF NOT EXISTS idx_managed_resources_kind ON managed_resources(kind, name, id);
 CREATE INDEX IF NOT EXISTS idx_managed_resources_cluster_kind ON managed_resources(cluster_id, kind);
 CREATE INDEX IF NOT EXISTS idx_sessions_username ON sessions(username);
 CREATE INDEX IF NOT EXISTS idx_api_tokens_username ON api_tokens(username, created, id);`); err != nil {
		return nil, err
	}
	c.cfg.Password = ""
	success = true
	// An invitation left in a stored command outlives the process that scheduled its scrub.
	c.scrubClusterJoinInvitations()
	go c.monitorHealth()
	return c, nil
}

func (c *Controller) Close() error {
	if c.stopCancel != nil {
		c.stopCancel()
	}
	close(c.stop)
	<-c.stopped
	c.bgWG.Wait()
	var readErr error
	if c.readDB != nil {
		readErr = c.readDB.Close()
	}
	err := c.db.Close()
	c.lock.Close()
	if err != nil {
		return err
	}
	return readErr
}

func random() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
func digest(s string) string { v := sha256.Sum256([]byte(s)); return hex.EncodeToString(v[:]) }
func stamp() string          { return time.Now().UTC().Format(time.RFC3339Nano) }
func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, msg string) {
	write(w, status, map[string]string{"error": msg})
}
func decode(w http.ResponseWriter, r *http.Request, v any) bool { return decodeLimit(w, r, v, 1<<20) }

// decodeLimit is decode with an explicit body cap. An operator's or API client's unknown field is a
// mistake, so it is refused.
func decodeLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	return decodeBody(w, r, v, limit, true)
}

// decodeHost decodes a message from Nex Core, accepting fields this Controller does not know so an
// additive change rolls out one host at a time; host reports carry the managed journal.
func decodeHost(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	return decodeBody(w, r, v, limit, false)
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any, limit int64, strict bool) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	d := json.NewDecoder(r.Body)
	if strict {
		d.DisallowUnknownFields()
	}
	if err := d.Decode(v); err != nil {
		if name, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
			fail(w, 400, "invalid JSON request: unknown field "+name)
			return false
		}
		fail(w, 400, "invalid JSON request")
		return false
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		fail(w, 400, "multiple JSON values")
		return false
	}
	return true
}

// stableRequestID refuses, with the rule it breaks, a request_id that is not a stable operation ID.
func stableRequestID(w http.ResponseWriter, id string) bool {
	if protocol.ValidSnapshotOperationID(id) {
		return true
	}
	fail(w, 400, "request_id must be 1 to 64 letters, digits, - or _, and start with a letter or digit")
	return false
}

func nameValid(s string) bool {
	return len(strings.TrimSpace(s)) > 0 && len(s) <= 200 && !strings.ContainsAny(s, "\r\n\x00")
}

// audit records an action. credential is how an account authenticated ("session" or
// "token:<id>:<name>", from requestCredential); hosts and the Controller itself record none.
func (c *Controller) audit(tx *sql.Tx, actor, credential, action, id string) error {
	return c.auditWithDetail(tx, actor, credential, action, id, "")
}

// auditWithDetail also records what the action did, for removals that delete the only record of it.
func (c *Controller) auditWithDetail(tx *sql.Tx, actor, credential, action, id, detail string) error {
	_, err := tx.Exec("INSERT INTO audit(actor,credential,action,resource_id,created_at,detail) VALUES(?,?,?,?,?,?)", actor, credential, action, id, stamp(), detail)
	return err
}
func (c *Controller) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /api/v1/session", c.login)
	m.HandleFunc("GET /api/v1/session", c.admin(c.session))
	m.HandleFunc("DELETE /api/v1/session", c.admin(c.logout))
	m.HandleFunc("GET /api/v1/accounts", c.admin(c.accounts))
	m.HandleFunc("POST /api/v1/accounts", c.admin(c.accounts))
	m.HandleFunc("PUT /api/v1/accounts/{username}", c.admin(c.updateAccount))
	m.HandleFunc("DELETE /api/v1/accounts/{username}", c.admin(c.deleteAccount))
	m.HandleFunc("GET /api/v1/accounts/{username}/tokens", c.admin(c.listTokens))
	m.HandleFunc("POST /api/v1/accounts/{username}/tokens", c.admin(c.createToken))
	m.HandleFunc("DELETE /api/v1/accounts/{username}/tokens/{id}", c.admin(c.revokeToken))
	c.registerOperations(m)
	m.HandleFunc("GET /api/v1/sites", c.admin(c.sites))
	m.HandleFunc("POST /api/v1/sites", c.admin(c.sites))
	m.HandleFunc("PUT /api/v1/clusters/{id}/name", c.admin(c.renameCluster))
	m.HandleFunc("PUT /api/v1/clusters/{id}/tag-colours/{tag}", c.admin(c.setClusterTagColour))
	m.HandleFunc("GET /api/v1/clusters/{id}/ha", c.admin(c.clusterHA))
	m.HandleFunc("PUT /api/v1/clusters/{id}/ha", c.admin(c.setClusterHA))
	m.HandleFunc("POST /api/v1/clusters/{id}/ha/approvals/{approval_id}", c.admin(c.decideClusterHAApproval))
	m.HandleFunc("GET /api/v1/clusters/{id}/apps", c.admin(c.clusterApps))
	m.HandleFunc("GET /api/v1/clusters/{id}/apps/usage", c.admin(c.clusterApplicationUsage))
	m.HandleFunc("POST /api/v1/clusters/{id}/apps", c.admin(c.installApp))
	m.HandleFunc("PUT /api/v1/clusters/{id}/apps/hosts/{host_id}", c.admin(c.setAppsHost))
	m.HandleFunc("PUT /api/v1/clusters/{id}/apps/registries/{server}", c.admin(c.setAppsRegistry))
	m.HandleFunc("DELETE /api/v1/clusters/{id}/apps/registries/{server}", c.admin(c.removeAppsRegistry))
	m.HandleFunc("POST /api/v1/clusters/{id}/apps/swarm-networks", c.admin(c.createAppsSwarmNetwork))
	m.HandleFunc("DELETE /api/v1/clusters/{id}/apps/swarm-networks/{network_id}", c.admin(c.removeAppsSwarmNetwork))
	m.HandleFunc("GET /api/v1/clusters/{id}/apps/catalogue", c.admin(c.appsCatalogue))
	m.HandleFunc("POST /api/v1/clusters/{id}/apps/catalogue/refresh", c.admin(c.refreshAppsCatalogue))
	m.HandleFunc("GET /api/v1/clusters/{id}/apps/catalogue/logos/{catalogue_id}/{app_id}", c.admin(c.appCatalogueLogo))
	m.HandleFunc("GET /api/v1/clusters/{id}/apps/catalogue/{catalogue_id}/{app_id}/screenshots/{file}", c.admin(c.appScreenshot))
	m.HandleFunc("POST /api/v1/clusters/{id}/apps/describe", c.admin(c.describeApp))
	m.HandleFunc("POST /api/v1/clusters/{id}/apps/backup-point", c.admin(c.appBackupPoint))
	m.HandleFunc("PATCH /api/v1/clusters/{id}/apps/{app_id}", c.admin(c.updateApp))
	m.HandleFunc("DELETE /api/v1/clusters/{id}/apps/{app_id}", c.admin(c.removeApp))
	m.HandleFunc("POST /api/v1/clusters/{id}/apps/{app_id}/power", c.admin(c.powerApp))
	m.HandleFunc("POST /api/v1/clusters/{id}/apps/{app_id}/move", c.admin(c.moveApp))
	m.HandleFunc("POST /api/v1/clusters/{id}/apps/{app_id}/rebalance", c.admin(c.rebalanceApp))
	m.HandleFunc("POST /api/v1/clusters/{id}/apps/{app_id}/reinstall", c.admin(c.reinstallApp))
	m.HandleFunc("GET /api/v1/clusters/{id}/apps/{app_id}/logs", c.admin(c.appLogs))
	m.HandleFunc("POST /api/v1/clusters/{id}/apps/{app_id}/logs/follow", c.admin(c.followAppLogs))
	m.HandleFunc("GET /api/v1/clusters/{id}/apps/{app_id}/logs/follow/{ticket}", c.admin(c.browserConsole))
	m.HandleFunc("POST /api/v1/clusters/{id}/apps/{app_id}/files", c.admin(c.appFiles))
	m.HandleFunc("GET /api/v1/clusters/{id}/apps/{app_id}/backup-folders", c.admin(c.appBackupFolders))
	m.HandleFunc("POST /api/v1/clusters/{id}/apps/{app_id}/backup", c.admin(c.backupAppNow))
	m.HandleFunc("POST /api/v1/clusters/{id}/apps/{app_id}/console", c.admin(c.openAppConsole))
	m.HandleFunc("GET /api/v1/clusters/{id}/apps/{app_id}/console/{ticket}", c.admin(c.browserConsole))
	m.HandleFunc("GET /api/v1/clusters", c.admin(c.clusters))
	m.HandleFunc("GET /api/v1/clusters/{id}/members", c.admin(c.clusterMembers))
	m.HandleFunc("POST /api/v1/clusters/{id}/members", c.admin(c.addClusterMember))
	m.HandleFunc("GET /api/v1/clusters/{id}/join-candidates", c.admin(c.clusterJoinCandidates))
	m.HandleFunc("POST /api/v1/clusters/{id}/members/{host_id}/maintenance", c.admin(c.setClusterMaintenance))
	m.HandleFunc("POST /api/v1/clusters/{id}/members/{host_id}/power", c.admin(c.powerClusterHost))
	m.HandleFunc("POST /api/v1/clusters/{id}/members/{host_id}/evacuation", c.admin(c.evacuateClusterHost))
	m.HandleFunc("POST /api/v1/clusters/{id}/members/{host_id}/evacuation/preview", c.admin(c.previewClusterEvacuation))
	m.HandleFunc("POST /api/v1/clusters/{id}/controller-handover", c.admin(c.handoverClusterMembers))
	m.HandleFunc("GET /api/v1/clusters/{id}/updates", c.admin(c.clusterUpdates))
	m.HandleFunc("POST /api/v1/clusters/{id}/updates/check", c.admin(c.relayClusterUpdate("check")))
	m.HandleFunc("POST /api/v1/clusters/{id}/updates/rollouts", c.admin(c.relayClusterUpdate("start")))
	m.HandleFunc("POST /api/v1/clusters/{id}/updates/rollouts/{rollout_id}/control", c.admin(c.relayClusterUpdate("control")))
	m.HandleFunc("POST /api/v1/clusters/{id}/master", c.admin(c.changeClusterMaster))
	m.HandleFunc("POST /api/v1/clusters/{id}/master/cancel", c.admin(c.cancelClusterMasterChange))
	m.HandleFunc("DELETE /api/v1/clusters/{id}/members/{host_id}", c.admin(c.ejectClusterMember))
	m.HandleFunc("POST /api/v1/clusters/{id}/master/promote/preflight", c.admin(c.promotionPreflight))
	m.HandleFunc("POST /api/v1/clusters/{id}/master/promote", c.admin(c.promoteClusterMaster))
	m.HandleFunc("GET /api/v1/clusters/{id}/recovery", c.admin(c.clusterRecovery))
	m.HandleFunc("POST /api/v1/clusters/{id}/recovery/discover", c.admin(c.relayClusterRecovery(protocol.ClusterRequestRecoveryDiscover)))
	m.HandleFunc("POST /api/v1/clusters/{id}/recovery/preflight", c.admin(c.relayClusterRecovery(protocol.ClusterRequestRecoveryPreflight)))
	m.HandleFunc("POST /api/v1/clusters/{id}/recovery", c.admin(c.recoverClusterVMs))
	m.HandleFunc("POST /api/v1/clusters/{id}/recovery/cancel", c.admin(c.cancelClusterRecovery))
	m.HandleFunc("GET /api/v1/hosts/{id}/network", c.admin(c.hostNetwork))
	m.HandleFunc("POST /api/v1/hosts/{id}/network", c.admin(c.changeHostNetwork))
	m.HandleFunc("GET /api/v1/hosts", c.admin(c.hosts))
	m.HandleFunc("GET /api/v1/vms", c.admin(c.appliances))
	m.HandleFunc("GET /api/v1/storage", c.admin(c.storage))
	m.HandleFunc("POST /api/v1/storage", c.admin(c.storage))
	m.HandleFunc("POST /api/v1/storage/discover", c.admin(c.discoverStorage))
	m.HandleFunc("POST /api/v1/storage/zfs/provision", c.admin(c.provisionZFSStorage))
	m.HandleFunc("POST /api/v1/storage/zfs/replace", c.admin(c.replaceZFSDisk))
	m.HandleFunc("POST /api/v1/storage/abandon-initialization", c.admin(c.abandonStorageInitialization))
	m.HandleFunc("POST /api/v1/storage/{id}/update", c.admin(c.updateStorage))
	m.HandleFunc("POST /api/v1/storage/{id}/recheck", c.admin(c.recheckStorage))
	m.HandleFunc("POST /api/v1/storage/{id}/detach", c.admin(c.detachStorage))
	m.HandleFunc("POST /api/v1/storage/{id}/import-vms", c.admin(c.importStorageVMs))
	m.HandleFunc("POST /api/v1/storage/{id}/files", c.admin(c.storageFiles))
	m.HandleFunc("POST /api/v1/storage/credentials", c.admin(c.storageCredentials))
	m.HandleFunc("GET /api/v1/storage/credentials", c.admin(c.storageCredentialReceipts))
	m.HandleFunc("GET /api/v1/storage/credentials/{request_id}", c.admin(c.storageCredentialStatus))
	m.HandleFunc("POST /api/v1/storage/credentials/{receipt}/retire", c.admin(c.retireStorageCredential))
	m.HandleFunc("GET /api/v1/networks", c.admin(c.networks))
	m.HandleFunc("POST /api/v1/networks", c.admin(c.networks))
	m.HandleFunc("GET /api/v1/bonds", c.admin(c.bonds))
	m.HandleFunc("POST /api/v1/bonds", c.admin(c.bonds))
	m.HandleFunc("PATCH /api/v1/bonds/{id}", c.admin(c.bondLifecycle))
	m.HandleFunc("DELETE /api/v1/bonds/{id}", c.admin(c.bondLifecycle))
	m.HandleFunc("POST /api/v1/network-operations/{parent_operation_id}/transport", c.admin(c.resumeBondNetworkTransport))
	m.HandleFunc("POST /api/v1/network-operations/{parent_operation_id}/cancel", c.admin(c.cancelBondNetwork))
	m.HandleFunc("DELETE /api/v1/networks/{id}", c.admin(c.removeNetwork))
	m.HandleFunc("PATCH /api/v1/networks/{id}", c.admin(c.renameNetwork))
	m.HandleFunc("PUT /api/v1/networks/{id}/host-uplinks/{host_id}", c.admin(c.mapNetworkHostUplink))
	m.HandleFunc("PUT /api/v1/networks/{id}/host-transports/{host_id}", c.admin(c.mapNetworkHostTransport))
	m.HandleFunc("GET /api/v1/media", c.admin(c.media))
	m.HandleFunc("POST /api/v1/media", c.admin(c.media))
	m.HandleFunc("POST /api/v1/media/download", c.admin(c.downloadMedia))
	m.HandleFunc("DELETE /api/v1/media/{id}", c.admin(c.deleteMedia))
	m.HandleFunc("POST /api/v1/vms", c.admin(c.createVM))
	m.HandleFunc("PUT /api/v1/vms/{id}", c.admin(c.updateVM))
	m.HandleFunc("DELETE /api/v1/vms/{id}", c.admin(c.deleteVM))
	m.HandleFunc("POST /api/v1/vms/{id}/release-retained", c.admin(c.releaseRetainedOriginals))
	m.HandleFunc("POST /api/v1/vms/{id}/disks/detach", c.admin(c.detachVMDisk))
	m.HandleFunc("POST /api/v1/vms/{id}/disks/migrate", c.admin(c.migrateVMDisk))
	m.HandleFunc("POST /api/v1/vms/{id}/disks/attach", c.admin(c.attachVMDisk))
	m.HandleFunc("POST /api/v1/vms/{id}/power", c.admin(c.powerVM))
	m.HandleFunc("POST /api/v1/vms/{id}/migrate", c.admin(c.migrateVM))
	m.HandleFunc("POST /api/v1/vms/{id}/migrate-preview", c.admin(c.migratePreview))
	m.HandleFunc("POST /api/v1/vms/{id}/migrate-preflight", c.admin(c.migratePreflight))
	m.HandleFunc("POST /api/v1/vms/{id}/cross-site/preflight", c.admin(c.crossSitePreflight))
	m.HandleFunc("POST /api/v1/vms/{id}/cross-site/migrate", c.admin(c.crossSiteMigrate))
	m.HandleFunc("POST /api/v1/vms/{id}/cross-site/cancel", c.admin(c.crossSiteCancel))
	m.HandleFunc("POST /api/v1/vms/{id}/cross-site/remove-source-copy", c.admin(c.crossSiteRemoveSourceCopy))
	m.HandleFunc("POST /api/v1/vms/{id}/snapshot-recovery/settle", c.admin(c.settleSnapshotRecovery))
	m.HandleFunc("POST /api/v1/vms/{id}/media", c.admin(c.mediaVM))
	m.HandleFunc("GET /api/v1/vms/{id}/snapshots", c.admin(c.listVMSnapshots))
	m.HandleFunc("POST /api/v1/vms/{id}/snapshots", c.admin(c.createVMSnapshot))
	m.HandleFunc("POST /api/v1/vms/{id}/snapshots/{snapshot_id}/revert", c.admin(c.revertVMSnapshot))
	m.HandleFunc("POST /api/v1/vms/{id}/snapshots/{snapshot_id}/delete", c.admin(c.deleteVMSnapshot))
	m.HandleFunc("POST /api/v1/vms/{id}/snapshots/delete", c.admin(c.deleteVMSnapshots))
	m.HandleFunc("POST /api/v1/vms/{id}/snapshots/{snapshot_id}/clone", c.admin(c.cloneVMSnapshot))
	m.HandleFunc("POST /api/v1/vms/{id}/clone", c.admin(c.cloneVM))
	m.HandleFunc("PATCH /api/v1/vms/{id}/snapshots/{snapshot_id}", c.admin(c.updateVMSnapshotMetadata))
	m.HandleFunc("GET /api/v1/clusters/{id}/backup-repositories", c.admin(c.listBackupRepositories))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-repositories", c.admin(c.createBackupRepository))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-repositories/{repo_id}/test", c.admin(c.testBackupRepository))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-repositories/{repo_id}/forget", c.admin(c.forgetBackupRepository))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-repositories/{repo_id}/refresh", c.admin(c.refreshBackupRepository))
	m.HandleFunc("GET /api/v1/clusters/{id}/backup-repositories/{repo_id}/orphans", c.admin(c.orphanedBackups))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-repositories/{repo_id}/orphan-cleanups", c.admin(c.cleanupOrphanedBackups))
	m.HandleFunc("GET /api/v1/clusters/{id}/backup-repositories/{repo_id}/orphan-cleanups/{request_id}", c.admin(c.orphanCleanupResult))
	m.HandleFunc("GET /api/v1/clusters/{id}/backup-repositories/{repo_id}/files", c.admin(c.backupRepositoryFiles))
	m.HandleFunc("GET /api/v1/clusters/{id}/backup-catalog", c.admin(c.listBackupCatalog))
	m.HandleFunc("GET /api/v1/clusters/{id}/protection-summary", c.admin(c.protectionSummary))
	m.HandleFunc("GET /api/v1/clusters/{id}/backup-runs", c.admin(c.listBackupRuns))
	m.HandleFunc("GET /api/v1/clusters/{id}/backup-workloads", c.admin(c.listBackupWorkloads))
	m.HandleFunc("GET /api/v1/clusters/{id}/backup-activity", c.admin(c.listBackupActivity))
	m.HandleFunc("GET /api/v1/clusters/{id}/backup-policies", c.admin(c.listBackupPolicies))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-policies", c.admin(c.createBackupPolicy))
	m.HandleFunc("PUT /api/v1/clusters/{id}/backup-policies/{policy_id}", c.admin(c.updateBackupPolicy))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-policies/{policy_id}/pause", c.admin(c.pauseBackupPolicy))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-policies/{policy_id}/delete", c.admin(c.deleteBackupPolicy))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-policies/{policy_id}/run-now", c.admin(c.runNowBackupPolicy))
	m.HandleFunc("GET /api/v1/clusters/{id}/snapshot-policies", c.admin(c.listSnapshotPolicies))
	m.HandleFunc("POST /api/v1/clusters/{id}/snapshot-policies", c.admin(c.createSnapshotPolicy))
	m.HandleFunc("PUT /api/v1/clusters/{id}/snapshot-policies/{policy_id}", c.admin(c.updateSnapshotPolicy))
	m.HandleFunc("POST /api/v1/clusters/{id}/snapshot-policies/{policy_id}/pause", c.admin(c.pauseSnapshotPolicy))
	m.HandleFunc("POST /api/v1/clusters/{id}/snapshot-policies/{policy_id}/delete", c.admin(c.deleteSnapshotPolicy))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-restore", c.admin(c.restoreBackupAsNew))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-restore/preview", c.admin(c.previewRestore))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-sign-ins", c.admin(c.startBackupSignIn))
	m.HandleFunc("GET /api/v1/clusters/{id}/backup-sign-ins/{request_id}", c.admin(c.backupSignIn))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-sign-ins/{request_id}/complete", c.admin(c.completeBackupSignIn))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-sign-ins/{request_id}/cancel", c.admin(c.cancelBackupSignIn))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-restore-replace", c.admin(c.restoreBackupReplace))
	m.HandleFunc("POST /api/v1/clusters/{id}/app-restore-replace", c.admin(c.restoreAppReplace))
	m.HandleFunc("POST /api/v1/clusters/{id}/app-restore-recreate", c.admin(c.restoreAppRecreate))
	m.HandleFunc("POST /api/v1/clusters/{id}/backup-protect", c.admin(c.protectBackupPoint))
	m.HandleFunc("POST /api/v1/vms/{id}/backup", c.admin(c.backupVMNow))
	m.HandleFunc("GET /api/v1/vms/{id}/backup-capacity", c.admin(c.vmBackupCapacity))
	m.HandleFunc("POST /api/v1/vms/{id}/console", c.admin(c.openConsole))
	m.HandleFunc("GET /api/v1/vms/{id}/console/{ticket}", c.admin(c.browserConsole))
	m.HandleFunc("POST /api/v1/hosts/{id}/console", c.admin(c.openHostConsole))
	m.HandleFunc("GET /api/v1/hosts/{id}/console/{ticket}", c.admin(c.browserConsole))
	m.HandleFunc("GET /api/v1/vms/{id}/stats", c.admin(c.vmStats))
	m.HandleFunc("GET /api/v1/hosts/{id}/stats", c.admin(c.hostStats))
	m.HandleFunc("GET /api/v1/hosts/{id}/apps/usage", c.admin(c.hostAppsUsage))
	m.HandleFunc("GET /api/v1/hosts/{id}/apps/processes", c.admin(c.hostAppProcesses))
	m.HandleFunc("GET /api/v1/hosts/{id}/apps/{app_id}/stats", c.admin(c.hostAppStats))
	m.HandleFunc("GET /api/v1/hosts/{id}/hardware", c.admin(c.hostHardware))
	m.HandleFunc("GET /api/v1/hosts/{id}/updates", c.admin(c.hostImageUpdates))
	m.HandleFunc("POST /api/v1/hosts/{id}/updates/{action}", c.admin(c.relayImageUpdate))
	m.HandleFunc("GET /api/v1/controller/version", c.admin(c.controllerVersion))
	m.HandleFunc("GET /api/v1/permissions", c.admin(c.permissionCatalogue))
	m.HandleFunc("GET /api/v1/controller/updates", c.admin(c.controllerImageUpdates))
	m.HandleFunc("POST /api/v1/controller/updates/{action}", c.admin(c.relayControllerUpdate))
	m.HandleFunc("POST /api/v1/hosts/{id}/system-disk", c.admin(c.replaceSystemDisk))
	m.HandleFunc("POST /api/v1/agent/console/{token}", c.agent(c.agentConsole))
	m.HandleFunc("POST /api/v1/agent/stats/{token}", c.agent(c.agentStats))
	m.HandleFunc("GET /api/v1/agent/media/{id}", c.agent(c.agentMedia))
	m.HandleFunc("POST /api/v1/appliances/adopt", c.admin(c.adoptAppliance))
	m.HandleFunc("POST /api/v1/appliances/bootstrap", c.admin(c.bootstrapAppliance))
	m.HandleFunc("POST /api/v1/enrollment-tokens", c.admin(c.token))
	m.HandleFunc("POST /api/v1/hosts/probe", c.admin(c.probeHost))
	m.HandleFunc("POST /api/v1/sites/{id}/hosts", c.admin(c.addSiteHost))
	m.HandleFunc("POST /api/v1/hosts/{id}/revoke", c.admin(c.revoke))
	m.HandleFunc("DELETE /api/v1/hosts/{id}", c.admin(c.removeHost))
	m.HandleFunc("DELETE /api/v1/clusters/{id}", c.admin(c.removeCluster))
	m.HandleFunc("DELETE /api/v1/sites/{id}", c.admin(c.deleteSite))
	m.HandleFunc("POST /api/v1/clusters/{id}/site", c.admin(c.moveClusterSite))
	m.HandleFunc("POST /api/v1/hosts/{id}/operations", c.admin(c.operation))
	m.HandleFunc("GET /api/v1/operations", c.admin(c.operations))
	m.HandleFunc("GET /api/v1/audit", c.admin(c.audits))
	m.HandleFunc("GET /api/v1/state", c.admin(c.stateSummary))
	m.HandleFunc("GET /api/v1/events", c.admin(c.events))
	m.HandleFunc("POST /api/v1/agent/enroll", c.enroll)
	m.HandleFunc("POST /api/v1/agent/report", c.agent(c.report))
	m.HandleFunc("GET /api/v1/agent/wake", c.agent(c.agentWake))
	m.HandleFunc("GET /api/v1/agent/storage/credentials/{handle}", c.agent(c.agentStorageCredential))
	m.HandleFunc("POST /api/v1/agent/storage/credentials/{handle}/ack", c.agent(c.acknowledgeStorageCredential))
	m.HandleFunc("POST /api/v1/agent/rotate", c.agent(c.rotate))
	m.HandleFunc("GET /source", func(w http.ResponseWriter, r *http.Request) {
		if c.cfg.SourcePath == "" {
			fail(w, 503, "matching source archive is not configured")
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="nex-source.tar.gz"`)
		http.ServeFile(w, r, c.cfg.SourcePath)
	})
	m.Handle("GET /api/docs/", http.StripPrefix("/api/docs/", newStaticFileServer(c.cfg.DocsPath)))
	m.HandleFunc("GET /api/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, filepath.Join(c.cfg.DocsPath, "openapi.json"))
	})
	m.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { fail(w, 404, "API route not found") })
	m.Handle("/", newStaticFileServer(c.cfg.UIPath))
	return compressMiddleware(etagMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		websecurity.Headers(w)
		m.ServeHTTP(w, r)
	})))
}
func sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	return o == "" || o == "https://"+r.Host
}
func (c *Controller) login(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		fail(w, 403, "origin rejected")
		return
	}
	var v struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decode(w, r, &v) {
		return
	}
	if len(v.Password) == 0 || len(v.Password) > 1024 || !nameValid(v.Username) {
		fail(w, 400, "invalid credential length")
		return
	}
	if !c.loginGate.Acquire(r.RemoteAddr, time.Now()) {
		fail(w, 429, "login rate limited or busy; retry shortly")
		return
	}
	defer c.loginGate.Release()
	c.accessMu.RLock()
	defer c.accessMu.RUnlock()
	var salt, expected string
	err := c.db.QueryRow("SELECT a.salt,a.password FROM admins a JOIN account_access g ON g.username=a.username WHERE a.username=? AND g.disabled=0", v.Username).Scan(&salt, &expected)
	if err != nil {
		salt = strings.Repeat("0", 64)
		expected = strings.Repeat("0", 64)
	}
	hash, _ := pbkdf2.Key(sha256.New, v.Password, []byte(salt), 600000, 32)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(hash)), []byte(expected)) != 1 || err != nil {
		fail(w, 401, "invalid credentials")
		return
	}
	token, csrf := random(), random()
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller could not save the session")
		return
	}
	defer tx.Rollback()
	now := time.Now()
	if _, err = tx.Exec("DELETE FROM sessions WHERE expires<=? OR idle_expires<=?", now.Unix(), now.Unix()); err != nil {
		fail(w, 500, "the Controller could not save the session")
		return
	}
	var count int
	if err = tx.QueryRow("SELECT count(*) FROM sessions").Scan(&count); err != nil {
		fail(w, 500, "the Controller could not save the session")
		return
	}
	if count >= websecurity.SessionLimit {
		fail(w, 429, "session limit reached")
		return
	}
	_, err = tx.Exec("INSERT INTO sessions(token,username,csrf,expires,idle_expires) VALUES(?,?,?,?,?)", digest(token), v.Username, csrf, now.Add(websecurity.AbsoluteLifetime).Unix(), now.Add(websecurity.IdleLifetime).Unix())
	if err != nil {
		fail(w, 500, "the Controller could not save the session")
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, 500, "the Controller could not save the session")
		return
	}

	http.SetCookie(w, &http.Cookie{Name: "__Host-nex_session", Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 28800})
	write(w, 200, map[string]string{"username": v.Username, "csrf_token": csrf})
}

type adminHandler func(http.ResponseWriter, *http.Request, string, string)

func (c *Controller) admin(next adminHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Go serves HEAD with the GET handler, and handlers that branch on GET take any other method as a
		// write; a HEAD request is a read everywhere below. The response still omits the body.
		if r.Method == http.MethodHead {
			r = withHeadRequest(r.Clone(r.Context()))
			r.Method = http.MethodGet
		}
		// A request with a Bearer Authorization header authenticates by API token only, never by its cookie.
		// A token is no ambient credential, so it needs no CSRF token and refreshes no idle timer.
		bearer := bearerRequest(r)
		var user, csrf string
		var cookie *http.Cookie
		if !bearer {
			var err error
			if cookie, err = r.Cookie("__Host-nex_session"); err != nil {
				fail(w, 401, "administrator login required")
				return
			}
			err = c.readDB.QueryRow("SELECT username,csrf FROM sessions WHERE token=? AND expires>? AND idle_expires>?", digest(cookie.Value), time.Now().Unix(), time.Now().Unix()).Scan(&user, &csrf)
			if err != nil {
				fail(w, 401, "session expired or invalid")
				return
			}
			if r.Method != "GET" && (!sameOrigin(r) || subtle.ConstantTimeCompare([]byte(csrf), []byte(r.Header.Get("X-CSRF-Token"))) != 1) {
				fail(w, 403, "CSRF token required")
				return
			}
		}
		accountWrite := r.Pattern == "POST /api/v1/accounts" || r.Pattern == "PUT /api/v1/accounts/{username}" || r.Pattern == "DELETE /api/v1/accounts/{username}"
		stream := slices.Contains(streamRoutes, r.Pattern) // revalidated under accessMu when it pairs
		var access accountAccess
		if !accountWrite && !stream {
			c.accessMu.RLock()
		}
		var tokenID, tokenName string
		var authenticated bool
		if bearer {
			user, tokenID, tokenName, authenticated = c.bearerAccount(r)
		} else {
			authenticated = c.currentSession(r, user)
		}
		var accessErr error
		if authenticated {
			access, accessErr = c.accountAccess(user)
		}
		if !accountWrite && !stream {
			c.accessMu.RUnlock()
		}
		// Own API tokens is what lets an account use its tokens: removing it stops them.
		if bearer && (!authenticated || accessErr != nil || access.Disabled || !access.usesTokens()) {
			fail(w, 401, "invalid or expired token")
			return
		}
		if bearer { // an accepted token's use is recorded at most once a minute
			now := time.Now().Unix()
			c.db.Exec("UPDATE api_tokens SET last_used=? WHERE id=? AND (last_used IS NULL OR last_used<=?)", now, tokenID, now-60)
		}
		if !authenticated {
			fail(w, 401, "session expired or invalid")
			return
		}
		if accessErr != nil || access.Disabled {
			fail(w, 401, "account disabled or unavailable")
			return
		}
		credential := "session"
		if bearer {
			credential = "token:" + tokenID + ":" + tokenName
		}
		r = withAccountAccess(withCredential(r, credential), access)
		if bearer && (stream || slices.Contains(consoleTicketRoutes, r.Pattern)) {
			fail(w, 403, "Consoles need a signed-in browser session.")
			return
		}
		// authorizeAccess reads the body of routes gated or scoped by a body field; the ISO upload streams.
		var body []byte
		if rule := routeRules[r.Pattern]; !access.FullAccess && r.Method != "GET" && r.Pattern != "POST /api/v1/media" &&
			(rule.operation != nil || rule.resolve == resolveBody || rule.resolve == resolveDual || r.Pattern == "POST /api/v1/vms/{id}/backup" || slices.Contains(bodyVMRoutes, r.Pattern)) {
			var ok bool
			if body, ok = bufferAccessRequest(w, r); !ok {
				return
			}
		}
		if !c.authorizeAccess(w, r, access, body) {
			return
		}
		if !bearer && r.Method != "GET" {
			if _, err := c.db.Exec("UPDATE sessions SET idle_expires=? WHERE token=?", time.Now().Add(websecurity.IdleLifetime).Unix(), digest(cookie.Value)); err != nil {
				fail(w, 500, "the Controller could not save the session")
				return
			}
		}
		// Token routes return the caller's own tokens. Backup capacity projects its own safe response.
		// GET /api/v1/events streams coarse change notifications without buffering.
		if !access.FullAccess && !stream && r.Pattern != "GET /api/v1/events" && r.URL.Path != "/api/v1/session" && r.URL.Path != "/api/v1/controller/version" && r.URL.Path != "/api/v1/permissions" &&
			routeRules[r.Pattern].permission != "api.tokens" && r.Pattern != backupCapacityRoute {
			c.scopedResponse(w, r, access, body, next, user, csrf)
			return
		}
		next(w, r, user, csrf)
	}
}
func (c *Controller) session(w http.ResponseWriter, r *http.Request, user, csrf string) {
	access, ok := requestAccountAccess(r)
	if !ok {
		var err error
		access, err = c.accountAccess(user)
		if err != nil {
			fail(w, 401, "account unavailable")
			return
		}
	}
	credential, _, _ := strings.Cut(requestCredential(r), ":")
	out := map[string]any{"username": user, "credential": credential, "full_access": access.FullAccess, "access": access.Access}
	if credential == "session" {
		out["csrf_token"] = csrf
	}
	write(w, 200, out)
}
func (c *Controller) controllerVersion(w http.ResponseWriter, r *http.Request, user, csrf string) {
	write(w, http.StatusOK, map[string]string{"version": version.Display()})
}
func (c *Controller) logout(w http.ResponseWriter, r *http.Request, user, csrf string) {
	if requestCredential(r) != "session" {
		fail(w, 400, "Token requests have no session")
		return
	}
	cookie, _ := r.Cookie("__Host-nex_session")
	if _, err := c.db.Exec("DELETE FROM sessions WHERE token=?", digest(cookie.Value)); err != nil {
		fail(w, 500, "the Controller could not save the sign-out")
		return
	}
	c.revokeCredentialConsoles(sessionCredential(r))
	http.SetCookie(w, &http.Cookie{Name: "__Host-nex_session", Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	write(w, 200, map[string]bool{"ok": true})
}
func (c *Controller) sites(w http.ResponseWriter, r *http.Request, user, csrf string) {
	if r.Method == "POST" {
		var v struct {
			Name string `json:"name"`
		}
		if !decode(w, r, &v) {
			return
		}
		if !nameValid(v.Name) {
			fail(w, 400, "name required (maximum 200 characters)")
			return
		}
		id := random()
		tx, err := c.db.Begin()
		if err != nil {
			fail(w, 500, "the Controller database is unavailable")
			return
		}
		defer tx.Rollback()
		_, err = tx.Exec("INSERT INTO sites VALUES(?,?)", id, strings.TrimSpace(v.Name))
		if err == nil {
			err = c.audit(tx, user, requestCredential(r), "site.create", id)
		}
		if err != nil || tx.Commit() != nil {
			fail(w, 500, "the Controller could not save the site")
			return
		}
		c.eventsHub.publish("sites", "audit")
		write(w, 201, protocol.Site{ID: id, Name: strings.TrimSpace(v.Name)})
		return
	}
	out, err := c.readSites()
	if err != nil {
		fail(w, 500, "site lookup failed")
		return
	}
	write(w, 200, out)
}

func (c *Controller) readSites() ([]protocol.Site, error) {
	return c.readSitesQ(c.readDB)
}

func (c *Controller) readSitesQ(q sqlQuerier) ([]protocol.Site, error) {
	rows, err := q.Query("SELECT id,name FROM sites ORDER BY name,id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.Site{}
	for rows.Next() {
		var v protocol.Site
		if err := rows.Scan(&v.ID, &v.Name); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Clusters are created only by host enrollment; the enrolling host is the cluster master.
func (c *Controller) clusters(w http.ResponseWriter, r *http.Request, user, csrf string) {
	out, err := c.readClusters()
	if err != nil {
		fail(w, 500, "cluster lookup failed")
		return
	}
	write(w, 200, out)
}

func (c *Controller) readClusters() ([]protocol.Cluster, error) {
	return c.readClustersQ(c.readDB)
}

func (c *Controller) readClustersQ(q sqlQuerier) ([]protocol.Cluster, error) {
	rows, err := q.Query("SELECT p.id,p.site_id,p.name,p.master_host_id,h.inventory FROM clusters p LEFT JOIN hosts h ON h.id=p.master_host_id ORDER BY p.name,p.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.Cluster{}
	for rows.Next() {
		var v protocol.Cluster
		var inv sql.NullString
		if err := rows.Scan(&v.ID, &v.SiteID, &v.Name, &v.MasterHostID, &inv); err != nil {
			return nil, err
		}
		// Tag colours are the master's durable membership, as its last report carried it.
		// An unreadable report leaves the colours out rather than failing the list.
		if inv.Valid {
			if parsed, err := c.invCache.getOrParse(v.MasterHostID, inv.String); err == nil && parsed.Managed != nil && parsed.Managed.Membership != nil && parsed.Managed.Membership.ClusterID == v.ID {
				v.TagColours = parsed.Managed.Membership.TagColours
			}
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (c *Controller) hosts(w http.ResponseWriter, r *http.Request, user, csrf string) {
	q := r.URL.Query()
	filterID := q.Get("id")
	summary := q.Get("fields") == "summary" || q.Get("include") == "summary"
	if q.Get("include") == "inventory" {
		summary = false
	}
	out, err := c.readHosts(filterID, summary)
	if err != nil {
		fail(w, 500, "host lookup failed")
		return
	}
	write(w, 200, out)
}

func (c *Controller) readHosts(filterID string, summary bool) ([]protocol.Host, error) {
	return c.readHostsQ(c.readDB, filterID, summary)
}

func (c *Controller) readHostsQ(q sqlQuerier, filterID string, summary bool) ([]protocol.Host, error) {
	query := "SELECT h.id,h.cluster_id,h.hostname,h.revoked,h.last_seen,h.inventory,coalesce(c.capabilities,'[]') FROM active_cluster_hosts h LEFT JOIN host_capabilities c ON c.host_id=h.id"
	var args []any
	if filterID != "" {
		query += " WHERE h.id=?"
		args = append(args, filterID)
	}
	query += " ORDER BY h.hostname,h.id"
	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.Host{}
	for rows.Next() {
		var v protocol.Host
		var seen, inv sql.NullString
		var capabilities string
		if err := rows.Scan(&v.ID, &v.ClusterID, &v.Hostname, &v.Revoked, &seen, &inv, &capabilities); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(capabilities), &v.Capabilities) != nil {
			return nil, errors.New("stored capabilities invalid")
		}
		v.Connection = "unknown"
		if seen.Valid {
			t, _ := time.Parse(time.RFC3339Nano, seen.String)
			v.LastSeen = &t
			v.Connection = "stale"
		}
		c.mu.Lock()
		t, ok := c.seen[v.ID]
		usage := c.hostUsage[v.ID]
		c.mu.Unlock()
		if ok && time.Since(t) <= c.cfg.StaleAfter {
			v.Connection = "fresh"
		}
		if v.Revoked {
			v.Connection = "revoked"
		}
		if inv.Valid {
			parsed, err := c.invCache.getOrParse(v.ID, inv.String)
			if err != nil {
				return nil, err
			}
			// Clone shallowly and copy Checks slice so mutating Freshness/CurrentUsage never races on cached inventory.
			copied := parsed
			copied.CurrentUsage = usage
			if len(parsed.Checks) > 0 {
				copied.Checks = slices.Clone(parsed.Checks)
				c.mu.Lock()
				for i := range copied.Checks {
					copied.Checks[i].Freshness = c.observationFreshness(v.ID + "/" + copied.Checks[i].Name)
				}
				c.mu.Unlock()
			}
			if summary {
				v.Inventory = summarizeInventory(&copied)
			} else {
				v.Inventory = &copied
			}
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (c *Controller) token(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var v struct {
		SiteID string `json:"site_id"`
		HostID string `json:"host_id"`
	}
	if !decode(w, r, &v) {
		return
	}
	token, expires, status, msg := c.mintEnrollmentToken(user, requestCredential(r), v.SiteID, v.HostID)
	if status != 0 {
		fail(w, status, msg)
		return
	}
	write(w, 201, map[string]any{"token": token, "expires_at": expires.UTC()})
}
func (c *Controller) revoke(w http.ResponseWriter, r *http.Request, user, csrf string) {
	id := r.PathValue("id")
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	res, err := tx.Exec("UPDATE hosts SET revoked=1 WHERE id=?", id)
	if err != nil {
		fail(w, 500, "revocation failed")
		return
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		fail(w, 404, "host not found")
		return
	}
	if _, err = tx.Exec("DELETE FROM certificates WHERE host_id=?", id); err != nil {
		fail(w, 500, "the Controller could not save the revocation")
		return
	}
	if _, err = tx.Exec("DELETE FROM tokens WHERE host_id=?", id); err != nil {
		fail(w, 500, "the Controller could not save the revocation")
		return
	}
	if c.audit(tx, user, requestCredential(r), "host.revoke", id) != nil || tx.Commit() != nil {
		fail(w, 500, "revocation failed")
		return
	}
	c.recheckConsoles()
	write(w, 200, map[string]bool{"ok": true})
}

// moveClusterSite implements POST /api/v1/clusters/{id}/site. Sites are Controller-scoped, so
// moving a cluster, with all its hosts, to another site changes only this Controller's record.
func (c *Controller) moveClusterSite(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var v struct {
		SiteID string `json:"site_id"`
	}
	if !decode(w, r, &v) {
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	var n int
	if tx.QueryRow("SELECT count(*) FROM sites WHERE id=?", v.SiteID).Scan(&n) != nil || n != 1 {
		fail(w, 400, "site does not exist")
		return
	}
	if pending, err := clusterSiteMovePending(tx, r.PathValue("id")); err != nil {
		fail(w, 500, "the Controller could not save the cluster")
		return
	} else if pending {
		fail(w, 409, "a host is still joining a cluster or holds an unused enrollment token for this cluster; try again once it has joined")
		return
	}
	res, err := tx.Exec("UPDATE clusters SET site_id=? WHERE id=?", v.SiteID, r.PathValue("id"))
	if err != nil {
		fail(w, 500, "the Controller could not save the cluster")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		fail(w, 404, "cluster not found")
		return
	}
	if c.audit(tx, user, requestCredential(r), "cluster.move-site", r.PathValue("id")) != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the cluster")
		return
	}
	c.recheckConsoles()
	write(w, 200, map[string]bool{"ok": true})
}

// clusterSiteMovePending is the pending-join guard that moving a cluster to another site, removing
// it and deleting its site all share. It reports whether a host is moving into or out of the
// cluster, whether Core has reported it or this Controller has only accepted the join, or an
// unused enrollment token awaits one. Adoption matches the host's cluster and its site, so
// changing either cluster meanwhile would strand the host. A token counts while a host can still use
// it: for a revoked host of the cluster and for a member its newest handover can still bring across.
func clusterSiteMovePending(tx *sql.Tx, cluster string) (bool, error) {
	rows, err := tx.Query("SELECT id,cluster_id,inventory FROM hosts WHERE inventory IS NOT NULL")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, current, raw string
		var inventory protocol.Inventory
		if rows.Scan(&id, &current, &raw) != nil || json.Unmarshal([]byte(raw), &inventory) != nil {
			continue
		}
		if m := reportedMembership(inventory); m != nil && m.MasterHostID != id && m.ClusterID != current && (current == cluster || m.ClusterID == cluster) {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	rows.Close()
	// Keep both the original source and current host assignment protected. Revocation cannot
	// recall a dispatched command, and a queued command can be delivered after re-enrollment.
	var joins int
	// A succeeded join is unreported only while the host still sits in the cluster it joined from; once it has moved to any other cluster (for example after an eject) the join is history.
	if err := tx.QueryRow("SELECT count(*) FROM managed_resources r JOIN operations o ON o.id=r.operation_id JOIN hosts h ON h.id=r.host_id WHERE r.kind='cluster-join' AND (o.status IN ('queued','dispatched','running','needs_attention') OR (o.status='succeeded' AND h.cluster_id=r.cluster_id AND h.cluster_id<>json_extract(r.payload,'$.cluster_id'))) AND (json_extract(r.payload,'$.cluster_id')=?1 OR r.cluster_id=?1 OR h.cluster_id=?1)", cluster).Scan(&joins); err != nil || joins > 0 {
		return joins > 0, err
	}
	// Enrollment takes a bound token to replace a revoked host or bring a member without
	// credentials across, including one with a passive Core projection here. A member added again another way leaves
	// its handover token unused, with nothing left to use it.
	now := time.Now().Unix()
	var tokens int
	if err := tx.QueryRow("SELECT count(*) FROM tokens t JOIN hosts h ON h.id=t.host_id WHERE h.cluster_id=? AND h.revoked=1 AND t.csr IS NULL AND t.expires>?", cluster, now).Scan(&tokens); err != nil || tokens > 0 {
		return tokens > 0, err
	}
	handover, err := lastControllerHandover(tx, cluster)
	if handover == nil {
		return false, err
	}
	for _, id := range handover.Named {
		if controllerLink(false, id, handover) != "converging" {
			continue // failed, expired or refused: no member can use this token
		}
		if err := tx.QueryRow("SELECT count(*) FROM tokens WHERE host_id=? AND csr IS NULL AND expires>? AND NOT EXISTS (SELECT 1 FROM hosts h WHERE h.id=tokens.host_id AND (h.revoked=1 OR EXISTS (SELECT 1 FROM certificates c WHERE c.host_id=h.id)))", id, now).Scan(&tokens); err != nil || tokens > 0 {
			return tokens > 0, err
		}
	}
	return false, nil
}

// removeHost implements DELETE /api/v1/hosts/{id}: it forgets a revoked host that is alone
// in its cluster, with that cluster, the empty clusters it once led and the Controller's mirrors
// of them. Core keeps its own state, so adding the host again later re-adopts its cluster. A
// member of a larger cluster is ejected first; the eject leaves it in a cluster of its own.
func (c *Controller) removeHost(w http.ResponseWriter, r *http.Request, user, csrf string) {
	id := r.PathValue("id")
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	var revoked bool
	var cluster string
	if err = tx.QueryRow("SELECT revoked,cluster_id FROM hosts WHERE id=?", id).Scan(&revoked, &cluster); err != nil {
		fail(w, 404, "host not found")
		return
	}
	var others int
	if tx.QueryRow("SELECT count(*) FROM hosts WHERE cluster_id=? AND id<>?", cluster, id).Scan(&others) != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	if !revoked {
		fail(w, 409, "revoke the host's access before removing it")
		return
	}
	if others != 0 {
		fail(w, 409, "the host shares its cluster with other hosts; eject it from the cluster first")
		return
	}
	if pending, err := clusterSiteMovePending(tx, cluster); err != nil {
		fail(w, 500, "host removal failed")
		return
	} else if pending {
		fail(w, 409, "a host is still joining a cluster or holds an unused enrollment token for this cluster; try again once it has joined")
		return
	}
	forgotten, err := forgetCluster(tx, cluster)
	if err != nil || c.auditWithDetail(tx, user, requestCredential(r), "host.remove", id, strings.Join(forgotten, "; ")) != nil || tx.Commit() != nil {
		fail(w, 500, "host removal failed")
		return
	}
	c.invCache.forget(id)
	c.catalogues.forget(cluster)
	c.protection.forget(cluster)
	write(w, 200, map[string]bool{"ok": true})
}

// removeCluster implements DELETE /api/v1/clusters/{id}: this Controller forgets the cluster and
// every host in it. Nothing is sent to the hosts; they keep running with their Core state, and
// adding the master again re-adopts the cluster.
func (c *Controller) removeCluster(w http.ResponseWriter, r *http.Request, user, csrf string) {
	id := r.PathValue("id")
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	var n int
	if tx.QueryRow("SELECT count(*) FROM clusters WHERE id=?", id).Scan(&n) != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	if n == 0 {
		fail(w, 404, "cluster not found")
		return
	}
	if pending, err := clusterSiteMovePending(tx, id); err != nil {
		fail(w, 500, "cluster removal failed")
		return
	} else if pending {
		fail(w, 409, "a host is still joining this cluster or holds an unused enrollment token for it; try again once it has joined")
		return
	}
	forgotten, err := forgetCluster(tx, id)
	if err != nil || c.auditWithDetail(tx, user, requestCredential(r), "cluster.remove", id, strings.Join(forgotten, "; ")) != nil || tx.Commit() != nil {
		fail(w, 500, "cluster removal failed")
		return
	}
	c.catalogues.forget(id)
	c.protection.forget(id)
	c.recheckConsoles()
	write(w, 200, map[string]bool{"ok": true})
}

// deleteSite implements DELETE /api/v1/sites/{id}: this Controller forgets the site, its
// enrollment tokens and every cluster in it. Like removeCluster, nothing changes on the hosts.
func (c *Controller) deleteSite(w http.ResponseWriter, r *http.Request, user, csrf string) {
	id := r.PathValue("id")
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	var name string
	switch err = tx.QueryRow("SELECT name FROM sites WHERE id=?", id).Scan(&name); {
	case err == sql.ErrNoRows:
		fail(w, 404, "site not found")
		return
	case err != nil:
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	rows, err := tx.Query("SELECT id FROM clusters WHERE site_id=? ORDER BY name,id", id)
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer rows.Close()
	var clusters []string
	for rows.Next() {
		var cluster string
		if err := rows.Scan(&cluster); err != nil {
			fail(w, 500, "the Controller's saved data is unreadable")
			return
		}
		clusters = append(clusters, cluster)
	}
	if err := rows.Err(); err != nil {
		fail(w, 500, "the Controller could not read its saved data")
		return
	}
	rows.Close()
	// Every cluster is checked before the first is forgotten: forgetting one deletes the rows
	// another's check reads.
	for _, cluster := range clusters {
		if pending, err := clusterSiteMovePending(tx, cluster); err != nil {
			fail(w, 500, "site deletion failed")
			return
		} else if pending {
			fail(w, 409, "a host is still joining a cluster in this site or holds an unused enrollment token for one; try again once it has joined")
			return
		}
	}
	detail := []string{fmt.Sprintf("site %q", name)}
	for _, cluster := range clusters {
		forgotten, err := forgetCluster(tx, cluster)
		if err != nil {
			fail(w, 500, "site deletion failed")
			return
		}
		detail = append(detail, forgotten...)
	}
	for _, q := range []string{"DELETE FROM tokens WHERE site_id=?", "DELETE FROM appliance_bootstraps WHERE site_id=?", "DELETE FROM sites WHERE id=?"} {
		if _, err = tx.Exec(q, id); err != nil {
			fail(w, 500, "site deletion failed")
			return
		}
	}
	if c.auditWithDetail(tx, user, requestCredential(r), "site.delete", id, strings.Join(detail, "; ")) != nil || tx.Commit() != nil {
		fail(w, 500, "site deletion failed")
		return
	}
	c.recheckConsoles()
	write(w, 200, map[string]bool{"ok": true})
}

// forgetCluster deletes this Controller's records of a cluster, its hosts and what it mirrors
// from them, and returns what it deleted in words, for the audit entry. Their certificates go
// too, so the hosts can no longer report here until added again.
func forgetCluster(tx *sql.Tx, cluster string) ([]string, error) {
	const hosts = "(SELECT id FROM hosts WHERE cluster_id=?1)"
	var name, members string
	err := tx.QueryRow("SELECT p.name,coalesce(group_concat(h.hostname||' ('||h.id||')',', ' ORDER BY h.hostname,h.id),'none') FROM clusters p LEFT JOIN hosts h ON h.cluster_id=p.id WHERE p.id=? GROUP BY p.id", cluster).Scan(&name, &members)
	if err == sql.ErrNoRows {
		return nil, nil // an earlier cluster of the same site already took it as its empty former cluster
	}
	if err != nil {
		return nil, err
	}
	forgotten := []string{fmt.Sprintf("cluster %q (%s), hosts: %s", name, cluster, members)}
	for _, q := range []string{
		"DELETE FROM managed_resources WHERE cluster_id=?1 OR host_id IN " + hosts + " OR operation_id IN (SELECT id FROM operations WHERE host_id IN " + hosts + ")",
		"DELETE FROM appliances WHERE cluster_id=?1 OR host_id IN " + hosts,
		"DELETE FROM operations WHERE host_id IN " + hosts,
		"DELETE FROM certificates WHERE host_id IN " + hosts,
		"DELETE FROM host_capabilities WHERE host_id IN " + hosts,
		"DELETE FROM health_states WHERE substr(resource_id,1,instr(resource_id,'/')-1) IN " + hosts,
		"DELETE FROM tokens WHERE host_id IN " + hosts,
	} {
		if _, err = tx.Exec(q, cluster); err != nil {
			return nil, err
		}
	}
	// A host that joined this cluster can leave its former cluster behind, empty. With its master
	// forgotten nothing can adopt it, so it goes too, whichever site it is in.
	rows, err := tx.Query("DELETE FROM clusters WHERE id<>?1 AND master_host_id IN "+hosts+" AND NOT EXISTS (SELECT 1 FROM hosts h WHERE h.cluster_id=clusters.id) AND NOT EXISTS (SELECT 1 FROM managed_resources r WHERE r.cluster_id=clusters.id) AND NOT EXISTS (SELECT 1 FROM appliances a WHERE a.cluster_id=clusters.id) RETURNING name,id", cluster)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var former, id string
		if err = rows.Scan(&former, &id); err != nil {
			rows.Close()
			return nil, err
		}
		forgotten = append(forgotten, fmt.Sprintf("empty former cluster %q (%s)", former, id))
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	for _, q := range []string{"DELETE FROM hosts WHERE cluster_id=?1", "DELETE FROM clusters WHERE id=?1"} {
		if _, err = tx.Exec(q, cluster); err != nil {
			return nil, err
		}
	}
	return forgotten, nil
}
func scanOperation(row interface{ Scan(...any) error }, extra ...any) (protocol.Operation, error) {
	var v protocol.Operation
	var created, updated string
	err := row.Scan(append([]any{&v.ID, &v.HostID, &v.Kind, &v.RequestID, &v.Status, &v.Error, &created, &updated, &v.Actor}, extra...)...)
	v.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	v.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return v, err
}
func (c *Controller) operation(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var v struct {
		Kind      string `json:"kind"`
		RequestID string `json:"request_id"`
	}
	if !decode(w, r, &v) {
		return
	}
	if v.Kind != "refresh-inventory" || !nameValid(v.RequestID) {
		fail(w, 400, "refresh-inventory and stable request_id required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	old, err := scanOperation(tx.QueryRow("SELECT * FROM operations WHERE request_id=?", v.RequestID))
	if err == nil {
		if old.HostID != r.PathValue("id") || old.Kind != v.Kind {
			fail(w, 409, "request_id already used for another operation")
			return
		}
		write(w, 200, old)
		return
	}
	var revoked bool
	if tx.QueryRow("SELECT revoked FROM active_cluster_hosts WHERE id=?", r.PathValue("id")).Scan(&revoked) != nil {
		fail(w, 404, "host not found")
		return
	}
	if revoked {
		fail(w, 409, "host is revoked")
		return
	}
	var n int
	if err = tx.QueryRow("SELECT count(*) FROM operations o WHERE o.host_id=? AND o.status IN ('queued','dispatched') AND (o.kind='refresh-inventory' OR EXISTS (SELECT 1 FROM active_cluster_resources r WHERE r.operation_id=o.id AND r.host_id=o.host_id))", r.PathValue("id")).Scan(&n); err != nil {
		fail(w, 500, "operation lookup failed")
		return
	}
	if n > 0 {
		fail(w, 409, "host already has a pending refresh")
		return
	}
	now := time.Now().UTC()
	op := protocol.Operation{ID: random(), HostID: r.PathValue("id"), Kind: v.Kind, RequestID: v.RequestID, Status: "queued", CreatedAt: now, UpdatedAt: now, Actor: user}
	_, err = tx.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", op.ID, op.HostID, op.Kind, op.RequestID, op.Status, "", now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), user)
	if err != nil || c.audit(tx, user, requestCredential(r), "operation.create", op.ID) != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the task")
		return
	}
	c.wakes.notify(op.HostID)
	siteID, clusterID := c.hostScope(op.HostID)
	c.eventsHub.publishScoped(siteID, clusterID, "operations", "audit")
	write(w, 202, op)
}

// opTimeLayout is fixed-width 9-digit UTC RFC 3339 so lexicographical order in SQLite
// matches exact nanosecond chronological order across timestamps with 0..9 fractional digits.
const opTimeLayout = "2006-01-02T15:04:05.000000000Z"

// sqlNormUTC normalizes stored UTC RFC 3339 timestamps (with 0..9 fractional digits) to
// opTimeLayout inside SQLite so ordering and range predicates are strictly chronological.
func sqlNormUTC(col string) string {
	return "substr(" + col + ",1,19)||'.'||substr(CASE WHEN substr(" + col + ",20,1)='.' THEN rtrim(substr(" + col + ",21),'Z') ELSE '' END||'000000000',1,9)||'Z'"
}

func parseOperationsCursor(raw string) (beforeTime, beforeID string, err error) {
	if raw == "" {
		return "", "", nil
	}
	ts, id, hasID := strings.Cut(raw, "|")
	parsed, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return "", "", errors.New("before must be an RFC 3339 timestamp or timestamp|id cursor")
	}
	if hasID && id == "" {
		return "", "", errors.New("before cursor id must not be empty")
	}
	return parsed.UTC().Format(opTimeLayout), id, nil
}

func formatOperationCursor(op protocol.Operation) string {
	return op.CreatedAt.UTC().Format(opTimeLayout) + "|" + op.ID
}

func (c *Controller) operations(w http.ResponseWriter, r *http.Request, user, csrf string) {
	q := r.URL.Query()
	limit := 1000
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1000 {
			fail(w, http.StatusBadRequest, "limit must be 1 to 1000")
			return
		}
		limit = n
	}
	since := q.Get("since")
	if since != "" {
		parsed, err := time.Parse(time.RFC3339Nano, since)
		if err != nil {
			fail(w, http.StatusBadRequest, "since must be an RFC 3339 timestamp")
			return
		}
		since = parsed.UTC().Format(opTimeLayout)
	}
	beforeRaw := q.Get("before")
	if beforeRaw == "" {
		beforeRaw = q.Get("cursor")
	}
	beforeTime, beforeID, err := parseOperationsCursor(beforeRaw)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	id := q.Get("id")
	access, hasAccess := requestAccountAccess(r)
	var out []protocol.Operation
	var hasMore bool
	var nextCursor string
	if hasAccess && !access.FullAccess {
		out, hasMore, nextCursor, err = c.readOperationsScoped(c.readDB, access, id, limit, since, beforeTime, beforeID)
	} else {
		out, hasMore, nextCursor, err = c.readOperationsPage(c.readDB, id, limit, since, beforeTime, beforeID)
	}
	if err != nil {
		fail(w, 500, "operation lookup failed")
		return
	}
	w.Header().Set("X-Has-More", strconv.FormatBool(hasMore))
	if nextCursor != "" {
		w.Header().Set("X-Next-Cursor", nextCursor)
	}
	write(w, 200, out)
}

func (c *Controller) readOperationsPage(q sqlQuerier, id string, limit int, since, beforeTime, beforeID string) ([]protocol.Operation, bool, string, error) {
	rows, err := c.readOperationsBatch(q, nil, id, limit+1, since, beforeTime, beforeID)
	if err != nil {
		return nil, false, "", err
	}
	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}
	nextCursor := ""
	if hasMore && len(rows) > 0 {
		nextCursor = formatOperationCursor(rows[len(rows)-1])
	}
	return rows, hasMore, nextCursor, nil
}

// readOperationsScoped filters to authorized clusters directly in SQL before applying limit so
// newer operations on other clusters never hide an operator's own history and every page cursor
// preserves exact (created_at, id) position without skipping tied timestamps or leaking foreign IDs.
func (c *Controller) readOperationsScoped(q sqlQuerier, access accountAccess, id string, limit int, since, beforeTime, beforeID string) ([]protocol.Operation, bool, string, error) {
	places, err := c.accessPlacesQ(q)
	if err != nil {
		return nil, false, "", err
	}
	covered := func(id string) bool {
		place, ok := places[id]
		return ok && access.covers(place[0], place[1])
	}
	clusterSet := map[string]struct{}{}
	for _, place := range places {
		if place[1] != "" && access.covers(place[0], place[1]) {
			clusterSet[place[1]] = struct{}{}
		}
	}
	if len(clusterSet) == 0 {
		return []protocol.Operation{}, false, "", nil
	}
	allowedClusters := make([]string, 0, len(clusterSet))
	for cid := range clusterSet {
		allowedClusters = append(allowedClusters, cid)
	}
	slices.Sort(allowedClusters)

	out := []protocol.Operation{}
	curTime, curID := beforeTime, beforeID
	batchSize := max(limit+1, 100)
	for {
		batch, err := c.readOperationsBatch(q, allowedClusters, id, batchSize, since, curTime, curID)
		if err != nil {
			return nil, false, "", err
		}
		if len(batch) == 0 {
			return out, false, "", nil
		}
		for _, op := range batch {
			if covered(op.HostID) && covered(op.ID) {
				if len(out) == limit {
					return out, true, formatOperationCursor(out[len(out)-1]), nil
				}
				out = append(out, op)
			}
		}
		if len(batch) < batchSize {
			return out, false, "", nil
		}
		last := batch[len(batch)-1]
		curTime, curID = last.CreatedAt.UTC().Format(opTimeLayout), last.ID
	}
}

func (c *Controller) readOperationsBatch(q sqlQuerier, allowedClusters []string, id string, limit int, since, beforeTime, beforeID string) ([]protocol.Operation, error) {
	// Never join hosts.inventory across 1,000 rows: load each needed host's cached inventory at most once.
	var where []string
	var args []any
	joinClause := "FROM operations o LEFT JOIN managed_resources r ON r.operation_id=o.id"
	if len(allowedClusters) > 0 {
		joinClause = "FROM operations o JOIN active_cluster_resources r ON r.operation_id=o.id"
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(allowedClusters)), ",")
		where = append(where, "r.cluster_id IN ("+placeholders+")")
		for _, cid := range allowedClusters {
			args = append(args, cid)
		}
	}
	if id != "" {
		where = append(where, "o.id=?")
		args = append(args, id)
	}
	normCreated := sqlNormUTC("o.created_at")
	normUpdated := sqlNormUTC("o.updated_at")
	if since != "" {
		where = append(where, normUpdated+" > ?")
		args = append(args, since)
	}
	if beforeTime != "" && beforeID != "" {
		where = append(where, "("+normCreated+" < ? OR ("+normCreated+" = ? AND o.id < ?))")
		args = append(args, beforeTime, beforeTime, beforeID)
	} else if beforeTime != "" {
		where = append(where, normCreated+" < ?")
		args = append(args, beforeTime)
	}
	query := `SELECT o.id, CASE WHEN o.kind LIKE 'backup-%' THEN coalesce(NULLIF(json_extract(r.command,'$.restore.host_id'),''),
			NULLIF(json_extract(r.command,'$.restore_replace.host_id'),''), NULLIF(json_extract(r.command,'$.vm.host_id'),''), o.host_id) ELSE o.host_id END,
		o.kind, o.request_id, o.status, o.error, o.created_at, o.updated_at, o.actor,
		coalesce(CASE WHEN o.kind='vm-power' THEN json_extract(r.payload,'$.vm_id')
			WHEN o.kind='backup-now' THEN r.name WHEN o.kind='backup-policy-run-now' THEN json_extract(r.command,'$.vm.id')
			WHEN (o.kind LIKE 'vm-%' AND o.kind!='vm-create') OR (o.kind LIKE 'snapshot-%' AND o.kind NOT LIKE 'snapshot-policy-%') OR o.kind LIKE 'cluster-migrate%' OR o.kind='cluster-snapshot-settle' THEN r.name END,''),
		coalesce(CASE WHEN o.kind='vm-power' THEN json_extract(r.payload,'$.action') WHEN o.kind='app-power' THEN json_extract(r.command,'$.apps.action') END,''),
		coalesce(CASE WHEN o.kind LIKE 'app-%' THEN coalesce(json_extract(r.command,'$.apps.app_id'), json_extract(r.command,'$.app_backup.app_id'), json_extract(r.command,'$.app_restore_replace.app_id')) END,''),
		coalesce(CASE WHEN o.kind LIKE 'app-%' THEN coalesce(json_extract(r.payload,'$.app_name'), json_extract(r.command,'$.apps.settings.name'), json_extract(r.command,'$.app_restore_recreate.name')) END,''),
		o.host_id
		` + joinClause
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY " + normCreated + " DESC, o.id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.Operation{}
	type pendingRow struct {
		op            protocol.Operation
		appID         string
		reportingHost string
		needsOutcome  bool
		isApp         bool
	}
	var pending []pendingRow
	neededHosts := map[string]bool{}
	for rows.Next() {
		var vmID, action, appID, appName, reportingHost string
		v, err := scanOperation(rows, &vmID, &action, &appID, &appName, &reportingHost)
		if err != nil {
			return nil, err
		}
		v.VMID, v.Action, v.AppName = vmID, action, appName
		needsOutcome := (snapshotOutcomeKind(v.Kind) || v.Kind == "vm-power" || v.Kind == protocol.BackupKindBackupNow || v.Kind == protocol.BackupKindPolicyRunNow) && v.VMID == "" ||
			v.Kind == "vm-disk-detach" || v.Kind == "vm-disk-migrate"
		isApp := strings.HasPrefix(v.Kind, "app-")
		if needsOutcome || isApp {
			neededHosts[reportingHost] = true
		}
		pending = append(pending, pendingRow{op: v, appID: appID, reportingHost: reportingHost, needsOutcome: needsOutcome, isApp: isApp})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()

	managed := map[string]*protocol.ManagedState{}
	for hostID := range neededHosts {
		var raw sql.NullString
		if q.QueryRow("SELECT inventory FROM hosts WHERE id=?", hostID).Scan(&raw) == nil && raw.Valid {
			if inv, err := c.invCache.getOrParse(hostID, raw.String); err == nil {
				managed[hostID] = inv.Managed
			}
		}
	}

	jobNames := map[string]map[string]string{} // reporting host → its cluster's backup job names
	for _, row := range pending {
		v := row.op
		appID := row.appID
		coreID := strings.TrimPrefix(v.RequestID, "adopt-outcome:"+row.reportingHost+":")
		if coreID == v.RequestID {
			coreID = v.ID
		}
		if row.needsOutcome {
			if state := managed[row.reportingHost]; state != nil {
				for _, outcome := range state.Outcomes {
					if outcome.Kind == v.Kind && outcome.OperationID == coreID {
						if v.Kind != protocol.BackupKindPolicyRunNow || outcome.Action == "vm" {
							v.VMID = outcome.ID
						}
						v.DetachedID = outcome.DetachedID
						if v.Kind == "vm-power" {
							v.Action = outcome.Action
						}
						if v.Kind == protocol.BackupKindBackupNow && outcome.Action != "" {
							names, ok := jobNames[row.reportingHost]
							if !ok {
								names = c.backupJobNames(q, row.reportingHost)
								jobNames[row.reportingHost] = names
							}
							v.BackupJob = cmp.Or(names[outcome.Action], outcome.Action)
						}
						break
					}
				}
			}
		}
		if row.isApp {
			if state := managed[row.reportingHost]; state != nil && state.Apps != nil {
				if id := state.Apps.OperationApps[coreID]; id != "" {
					appID = id
				}
				if appID == "" && v.Kind == protocol.BackupKindAppBackupNow {
					for _, outcome := range state.Outcomes {
						if outcome.Kind == v.Kind && outcome.OperationID == coreID {
							appID = outcome.ID
							break
						}
					}
				}
				if app, ok := reportedApp(*state.Apps, appID); ok {
					v.AppID, v.AppName = appID, app.Settings.Name
				}
			}
		}
		out = append(out, v)
	}
	return out, nil
}

// backupJobNames maps the backup job IDs of host's cluster to their names, from the cluster
// master's last report. A task of a job that is gone shows the job's ID.
func (c *Controller) backupJobNames(q sqlQuerier, host string) map[string]string {
	names := map[string]string{}
	var master string
	var raw sql.NullString
	if q.QueryRow("SELECT m.id,m.inventory FROM hosts h JOIN clusters p ON p.id=h.cluster_id JOIN hosts m ON m.id=p.master_host_id WHERE h.id=?", host).Scan(&master, &raw) == nil && raw.Valid {
		if inv, err := c.invCache.getOrParse(master, raw.String); err == nil && inv.Managed != nil {
			for _, policy := range inv.Managed.BackupPolicies {
				names[policy.ID] = policy.Name
			}
		}
	}
	return names
}

func (c *Controller) audits(w http.ResponseWriter, r *http.Request, user, csrf string) {
	q := r.URL.Query()
	limit := 1000
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1000 {
			fail(w, http.StatusBadRequest, "limit must be 1 to 1000")
			return
		}
		limit = n
	}
	var sinceID, beforeID int64
	hasSince, hasBefore := false, false
	if raw := q.Get("since"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id < 0 {
			fail(w, http.StatusBadRequest, "since must be a non-negative integer id")
			return
		}
		sinceID, hasSince = id, true
	}
	beforeRaw := q.Get("before")
	if beforeRaw == "" {
		beforeRaw = q.Get("cursor")
	}
	if beforeRaw != "" {
		id, err := strconv.ParseInt(beforeRaw, 10, 64)
		if err != nil || id < 0 {
			fail(w, http.StatusBadRequest, "before must be a non-negative integer id")
			return
		}
		beforeID, hasBefore = id, true
	}
	queryBatch := func(curBefore int64, useBefore bool, batchLimit int) ([]protocol.Audit, error) {
		var where []string
		var args []any
		if hasSince {
			where = append(where, "id > ?")
			args = append(args, sinceID)
		}
		if useBefore {
			where = append(where, "id < ?")
			args = append(args, curBefore)
		}
		query := "SELECT id,actor,credential,action,resource_id,created_at,detail FROM audit"
		if len(where) > 0 {
			query += " WHERE " + strings.Join(where, " AND ")
		}
		query += " ORDER BY id DESC LIMIT ?"
		args = append(args, batchLimit)
		rows, err := c.readDB.Query(query, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		batch := []protocol.Audit{}
		for rows.Next() {
			var v protocol.Audit
			var t string
			if err := rows.Scan(&v.ID, &v.Actor, &v.Credential, &v.Action, &v.ResourceID, &t, &v.Detail); err != nil {
				return nil, err
			}
			v.CreatedAt, _ = time.Parse(time.RFC3339Nano, t)
			batch = append(batch, v)
		}
		return batch, rows.Err()
	}

	access, hasAccess := requestAccountAccess(r)
	out := []protocol.Audit{}
	hasMore := false
	nextCursor := ""
	if !hasAccess || access.FullAccess {
		batch, err := queryBatch(beforeID, hasBefore, limit+1)
		if err != nil {
			fail(w, 500, "audit lookup failed")
			return
		}
		if len(batch) > limit {
			hasMore = true
			out = batch[:limit]
			nextCursor = strconv.FormatInt(out[len(out)-1].ID, 10)
		} else {
			out = batch
		}
	} else {
		places, err := c.accessPlaces()
		if err != nil {
			fail(w, 500, "scope lookup failed")
			return
		}
		visible := func(v protocol.Audit) bool {
			if strings.HasPrefix(v.Action, "account.") || strings.HasPrefix(v.Action, "token.") {
				return false
			}
			if access.allows("audit.read", "", "") {
				return true
			}
			place, ok := places[v.ResourceID]
			if !ok || !access.covers(place[0], place[1]) {
				return false
			}
			return access.allows("audit.read", place[0], place[1]) || scopedAuditAction(v.Action)
		}
		curBefore, useBefore := beforeID, hasBefore
		batchSize := max(limit*2, 200)
		const maxScan = 10000
		scanned := 0
		for {
			batch, err := queryBatch(curBefore, useBefore, batchSize)
			if err != nil {
				fail(w, 500, "audit lookup failed")
				return
			}
			if len(batch) == 0 {
				break
			}
			done := false
			for _, v := range batch {
				scanned++
				if visible(v) {
					if len(out) == limit {
						hasMore = true
						nextCursor = strconv.FormatInt(out[len(out)-1].ID, 10)
						done = true
						break
					}
					out = append(out, v)
				}
			}
			if done {
				break
			}
			lastID := batch[len(batch)-1].ID
			curBefore, useBefore = lastID, true
			if len(batch) < batchSize {
				break
			}
			if scanned >= maxScan {
				hasMore = true
				nextCursor = strconv.FormatInt(lastID, 10)
				break
			}
		}
	}
	w.Header().Set("X-Has-More", strconv.FormatBool(hasMore))
	if nextCursor != "" {
		w.Header().Set("X-Next-Cursor", nextCursor)
	}
	write(w, 200, out)
}
