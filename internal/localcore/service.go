// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"github.com/nexvirtualization/nex/internal/websecurity"
)

type Config struct {
	DataDir, AgentStateDir, UIPath, DocsPath, SourcePath string
	Authenticate                                         func(context.Context, string) error
	Engine                                               vmhost.Config
	// ImageUpdate replaces the update engine the service builds for itself (tests).
	ImageUpdate *nexupdate.Engine
	// ListenAddr is the HTTPS listen address, from which the host page address is derived.
	ListenAddr string
	// HostPower and Journal replace the systemctl and journalctl calls (tests).
	HostPower func(ctx context.Context, action string) error
	Journal   func(ctx context.Context, args ...string) ([]byte, error)
}

// ClusterPeerHandler serves the isolated Core-to-Core join endpoint; it never accepts an
// operator session or Controller command as membership authority.
func (s *Service) ClusterPeerHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handoffAgents.Lock()
		a, err := getHandoffAgent(s.cfg.AgentStateDir)
		handoffAgents.Unlock()
		if err != nil {
			http.Error(w, "cluster peer unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/api/v1/cluster/storage" || strings.HasPrefix(r.URL.Path, "/api/v1/cluster/storage/") {
			agent.ClusterStorageHandler(a.store).ServeHTTP(w, r)
			return
		}
		agent.ClusterPeerHandler(a.store).ServeHTTP(w, r)
	})
}

func (s *Service) ClusterPeerTLSConfig() (*tls.Config, error) {
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		return nil, err
	}
	return agent.ClusterPeerTLSConfig(a.store)
}

type Service struct {
	cfg        Config
	engine     *vmhost.Engine
	mu         sync.Mutex
	sessions   map[string]session
	loginGate  websecurity.LoginGate
	operations map[string]deployment
	active     map[string]bool
	ctx        context.Context
	cancel     context.CancelFunc
	lock       *os.File
	wg         sync.WaitGroup
	enrollMu   sync.Mutex
	// imageUpdate is this host's update engine.
	imageUpdate *nexupdate.Engine
	bulk        map[string]bulkPower
	bulkActive  map[string]bool
	bulkErrors  map[string]string
}
type DeployRequest struct {
	RequestID     string   `json:"request_id"`
	Name          string   `json:"name"`
	Hostname      string   `json:"hostname"`
	CPUs          int      `json:"cpus"`
	MemoryMiB     int      `json:"memory_mib"`
	DiskGiB       int      `json:"disk_gib"`
	NetworkMode   string   `json:"network_mode,omitempty"`
	AddressCIDR   string   `json:"address_cidr"`
	Gateway       string   `json:"gateway"`
	DNS           []string `json:"dns"`
	AdminPassword string   `json:"admin_password"`
	SiteName      string   `json:"site_name"`
	Bridge        string   `json:"bridge"`
	StorageDir    string   `json:"storage_dir"`
}
type deployment struct {
	Operation   vmhost.Operation `json:"operation"`
	Request     DeployRequest    `json:"request"`
	Digest      string           `json:"digest"`
	Certificate string           `json:"certificate"`
	Key         string           `json:"key,omitempty"`
}

var validID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}$`)

func Open(cfg Config) (*Service, error) {
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		return nil, err
	}
	st, err := os.Lstat(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("local state directory must be private 0700")
	}
	fd, err := syscall.Open(filepath.Join(cfg.DataDir, "lock"), syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	lock := os.NewFile(uintptr(fd), "lock")
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("local service already running")
	}
	s := &Service{cfg: cfg, lock: lock, sessions: map[string]session{}, operations: map[string]deployment{}, active: map[string]bool{}}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	ok := false
	defer func() {
		if !ok {
			s.cancel()
			lock.Close()
		}
	}()
	if s.cfg.Authenticate == nil {
		s.cfg.Authenticate = authenticateRoot
	}
	if s.cfg.HostPower == nil {
		s.cfg.HostPower = systemPower
	}
	if s.cfg.Journal == nil {
		s.cfg.Journal = runJournalctl
	}
	err = readPrivate(filepath.Join(cfg.DataDir, "deployments.json"), &s.operations)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if s.operations == nil {
		s.operations = map[string]deployment{}
	}
	s.engine, err = vmhost.New(cfg.Engine)
	if err != nil {
		return nil, err
	}
	if err = s.openBulkPower(); err != nil {
		return nil, err
	}
	s.imageUpdate = s.newImageUpdateEngine()
	// The embedded agent relays the Controller's update actions to this same engine, so the
	// host has exactly one writer of its update record.
	agent.SetImageUpdater(s.imageUpdate)
	agent.RegisterHostLocalProxy(s.cfg.AgentStateDir, s.peerProxyHandler())
	s.resumeBulkPower()
	ok = true
	return s, nil
}
func (s *Service) Close() error {
	s.mu.Lock()
	s.cancel()
	s.mu.Unlock()
	s.wg.Wait()
	agent.UnregisterHostLocalProxy(s.cfg.AgentStateDir)
	// The embedded enrollment agent is not on s.wg; wait for it so callers (and
	// testing.T.TempDir cleanup) can remove AgentStateDir without racing Save().
	releaseHandoffAgent(s.cfg.AgentStateDir)
	agent.SetImageUpdater(nil)
	s.imageUpdate.Close()
	return s.lock.Close()
}

// HTTP/1.1 is preferred so the console WebSocket can upgrade; HTTP/2 cannot be hijacked.
func (s *Service) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}
}
func (s *Service) persist() error {
	return savePrivate(filepath.Join(s.cfg.DataDir, "deployments.json"), s.operations)
}
func (s *Service) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /api/local/v1/session", s.login)
	m.HandleFunc("GET /api/local/v1/session", s.auth(s.getSession))
	m.HandleFunc("POST /api/local/v1/session/refresh", s.auth(s.refreshSession))
	m.HandleFunc("DELETE /api/local/v1/session", s.auth(s.logout))
	m.HandleFunc("GET /api/local/v1/host", s.auth(s.host))
	m.HandleFunc("POST /api/local/v1/enrollment", s.auth(s.enrollment))
	m.HandleFunc("GET /api/local/v1/cluster", s.auth(s.cluster))
	m.HandleFunc("POST /api/local/v1/cluster/join", s.auth(s.joinCluster))
	m.HandleFunc("POST /api/local/v1/cluster/join-csr", s.auth(s.clusterJoinCSR))
	m.HandleFunc("POST /api/local/v1/cluster/join-offer", s.auth(s.clusterJoinOffer))
	m.HandleFunc("POST /api/local/v1/cluster/promotion-preflight", s.auth(s.clusterPromotionPreflight))
	m.HandleFunc("POST /api/local/v1/cluster/promote", s.auth(s.clusterPromote))
	m.HandleFunc("POST /api/local/v1/cluster/master", s.auth(s.clusterMaster))
	m.HandleFunc("POST /api/local/v1/cluster/members/{host_id}/eject", s.auth(s.clusterEject))
	m.HandleFunc("POST /api/local/v1/cluster/invitations", s.auth(s.clusterInvitation))
	m.HandleFunc("POST /api/local/v1/cluster/join-invitation", s.auth(s.clusterJoinInvitation))
	m.HandleFunc("POST /api/local/v1/cluster/join-recovery", s.auth(s.clusterJoinRecovery))
	m.HandleFunc("GET /api/local/v1/cluster/operations/{operation_id}", s.auth(s.clusterOperation))
	m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/snapshots", s.auth(s.createClusterSnapshot))
	m.HandleFunc("GET /api/local/v1/cluster/vms/{id}/snapshots", s.auth(s.clusterSnapshots))
	m.HandleFunc("GET /api/local/v1/cluster/vms/{id}/snapshot-operations/{operation_id}", s.auth(s.clusterSnapshotOperation))
	m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/snapshots/{snapshot_id}/revert", s.auth(s.revertClusterSnapshot))
	m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/snapshots/{snapshot_id}/delete", s.auth(s.deleteClusterSnapshot))
	m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/snapshots/{snapshot_id}/clone", s.auth(s.cloneClusterSnapshot))
	m.HandleFunc("PATCH /api/local/v1/cluster/vms/{id}/snapshots/{snapshot_id}", s.auth(s.updateClusterSnapshot))
	m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/snapshot-recovery/settle", s.auth(s.settleClusterVMSnapshot))
	m.HandleFunc("GET /api/local/v1/cluster/backup-repositories", s.auth(s.listBackupRepositories))
	m.HandleFunc("POST /api/local/v1/cluster/backup-repositories", s.auth(s.registerBackupRepository))
	m.HandleFunc("POST /api/local/v1/cluster/backup-repositories/{id}/test", s.auth(s.testBackupRepository))
	m.HandleFunc("POST /api/local/v1/cluster/backup-repositories/{id}/forget", s.auth(s.forgetBackupRepository))
	m.HandleFunc("POST /api/local/v1/cluster/backup-repositories/{id}/refresh", s.auth(s.refreshBackupRepository))
	m.HandleFunc("GET /api/local/v1/cluster/backup-repositories/{id}/orphans", s.auth(s.listBackupOrphans))
	m.HandleFunc("POST /api/local/v1/cluster/backup-repositories/{id}/orphan-cleanups", s.auth(s.cleanupOrphanedBackups))
	m.HandleFunc("GET /api/local/v1/cluster/backup-orphan-cleanups/{operation_id}", s.auth(s.orphanCleanupResult))
	m.HandleFunc("GET /api/local/v1/cluster/backup-catalog", s.auth(s.listBackupCatalog))
	m.HandleFunc("GET /api/local/v1/cluster/backup-runs", s.auth(s.listBackupRuns))
	m.HandleFunc("GET /api/local/v1/cluster/backup-policies", s.auth(s.listBackupPolicies))
	m.HandleFunc("POST /api/local/v1/cluster/backup-policies", s.auth(s.upsertBackupPolicy))
	m.HandleFunc("POST /api/local/v1/cluster/backup-policies/{id}/pause", s.auth(s.pauseBackupPolicy))
	m.HandleFunc("POST /api/local/v1/cluster/backup-policies/{id}/delete", s.auth(s.deleteBackupPolicy))
	m.HandleFunc("POST /api/local/v1/cluster/backup-policies/{id}/run-now", s.auth(s.runNowBackupPolicy))
	m.HandleFunc("GET /api/local/v1/cluster/snapshot-policies", s.auth(s.listSnapshotPolicies))
	m.HandleFunc("POST /api/local/v1/cluster/snapshot-policies", s.auth(s.upsertSnapshotPolicy))
	m.HandleFunc("POST /api/local/v1/cluster/snapshot-policies/{id}/pause", s.auth(s.pauseSnapshotPolicy))
	m.HandleFunc("POST /api/local/v1/cluster/snapshot-policies/{id}/delete", s.auth(s.deleteSnapshotPolicy))
	m.HandleFunc("GET /api/local/v1/cluster/backup-operations/{operation_id}", s.auth(s.backupOperation))
	m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/backup", s.auth(s.backupNow))
	m.HandleFunc("POST /api/local/v1/cluster/backup-restore", s.auth(s.restoreBackupAsNew))
	m.HandleFunc("POST /api/local/v1/cluster/backup-restore/preview", s.auth(s.previewRestore))
	m.HandleFunc("POST /api/local/v1/cluster/backup-sign-ins", s.auth(s.startBackupSignIn))
	m.HandleFunc("GET /api/local/v1/cluster/backup-sign-ins/{request_id}", s.auth(s.backupSignIn))
	m.HandleFunc("POST /api/local/v1/cluster/backup-sign-ins/{request_id}/complete", s.auth(s.completeBackupSignIn))
	m.HandleFunc("POST /api/local/v1/cluster/backup-sign-ins/{request_id}/cancel", s.auth(s.cancelBackupSignIn))
	m.HandleFunc("POST /api/local/v1/cluster/backup-restore-replace", s.auth(s.restoreBackupReplace))
	m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/release-retained", s.auth(s.releaseRetainedOriginals))
	m.HandleFunc("POST /api/local/v1/cluster/backup-protect", s.auth(s.protectBackupPoint))
	m.HandleFunc("GET /api/local/v1/cluster/backup-status", s.auth(s.backupStatus))
	m.HandleFunc("GET /api/local/v1/operations", s.auth(s.coreOperations))
	m.HandleFunc("POST /api/local/v1/operations/diagnostics", s.auth(s.coreOperations))
	m.HandleFunc("GET /api/local/v1/operations/diagnostics/{diagnostic_id}", s.auth(s.coreOperations))
	m.HandleFunc("GET /api/local/v1/cluster/updates", s.auth(s.clusterUpdates))
	m.HandleFunc("POST /api/local/v1/cluster/updates/rollouts", s.auth(s.clusterUpdateStart))
	m.HandleFunc("GET /api/local/v1/cluster/updates/rollouts/{id}", s.auth(s.clusterUpdateRollout))
	m.HandleFunc("POST /api/local/v1/cluster/updates/rollouts/{id}/control", s.auth(s.clusterUpdateControl))
	m.HandleFunc("GET /api/local/v1/vms", s.auth(s.vms))
	m.HandleFunc("POST /api/local/v1/vms/power-all", s.auth(s.submitBulkPower))
	m.HandleFunc("GET /api/local/v1/vms/power-all", s.auth(s.listBulkPower))
	m.HandleFunc("GET /api/local/v1/vms/power-all/{request_id}/status", s.auth(s.getBulkPower))
	m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/power", s.auth(s.clusterVMPower))
	m.HandleFunc("POST /api/local/v1/host/power", s.auth(s.hostPower))
	m.HandleFunc("GET /api/local/v1/logs", s.auth(s.logs))
	m.HandleFunc("POST /api/local/v1/console/unlock", s.consoleUnlock)
	s.registerAccessRoutes(m)
	m.HandleFunc("POST /api/local/v1/vms/{id}/actions", s.auth(s.power))
	m.HandleFunc("GET /api/local/v1/vms/{id}/console", s.auth(s.console))
	m.HandleFunc("POST /api/local/v1/deployments", s.auth(s.deploy))
	m.HandleFunc("GET /api/local/v1/deployments", s.auth(s.deployments))
	m.HandleFunc("GET /api/local/v1/deployments/{id}", s.auth(s.operation))
	m.HandleFunc("POST /api/local/v1/deployments/{id}/retry", s.auth(s.retry))
	m.HandleFunc("GET /api/local/v1/updates", s.auth(s.updates))
	m.HandleFunc("POST /api/local/v1/updates/apply", s.auth(s.applyUpdate))
	m.HandleFunc("POST /api/local/v1/updates/check", s.auth(s.checkUpdates))
	m.HandleFunc("POST /api/local/v1/updates/activate", s.auth(s.activateUpdate()))
	m.HandleFunc("POST /api/local/v1/updates/rollback", s.auth(s.rollbackUpdate()))
	m.HandleFunc("POST /api/local/v1/updates/cancel", s.auth(s.cancelUpdate()))
	m.HandleFunc("GET /api/local/v1/updates/operations/{id}", s.auth(s.updateOperation))
	m.HandleFunc("PUT /api/local/v1/updates/settings", s.auth(s.updateSettings))
	m.HandleFunc("GET /api/local/v1/updates/media", s.auth(s.updateMedia))
	m.HandleFunc("POST /api/local/v1/updates/import", s.auth(s.importUpdate))
	m.HandleFunc("POST /api/local/v1/updates/components/{id}/fetch", s.auth(s.fetchComponent))
	s.mountRegisteredRoutes(m)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, map[string]string{"status": "ok"}) })
	m.Handle("GET /api/docs/", http.StripPrefix("/api/docs/", http.FileServer(http.Dir(s.cfg.DocsPath))))
	m.HandleFunc("GET /source", func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, s.cfg.SourcePath) })
	m.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.ServeFile(w, r, filepath.Join(s.cfg.UIPath, "local.html"))
			return
		}
		http.FileServer(http.Dir(s.cfg.UIPath)).ServeHTTP(w, r)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		websecurity.Headers(w)
		root := viaRootSocket(r)
		if r.TLS == nil && !root {
			fail(w, 400, "HTTPS required")
			return
		}
		if root && strings.HasPrefix(r.URL.Path, "/api/local/v1/session") {
			fail(w, 404, "sessions do not exist on the root socket")
			return
		}
		if !root && r.Method != "GET" && r.Method != "HEAD" {
			if r.Header.Get("Origin") != "https://"+r.Host {
				fail(w, 403, "same-origin request required")
				return
			}
		}
		m.ServeHTTP(w, r)
	})
}
func (s *Service) host(w http.ResponseWriter, r *http.Request) {
	hostname, _ := os.Hostname()
	pre, err := s.engine.Preflight(r.Context(), vmhost.DeploySpec{CPUs: 2, MemoryMiB: 4096, DiskGiB: 32})
	if err != nil {
		fail(w, 503, "the host readiness check is unavailable")
		return
	}
	hostID, controllerURL := s.enrollmentState()
	status := map[string]any{"hostname": hostname, "bridge": s.cfg.Engine.Bridge, "storage_dir": s.cfg.Engine.StorageDir, "defaults": map[string]int{"cpus": 2, "memory_mib": 4096, "disk_gib": 32}, "preflight": pre, "host_id": hostID, "controller": controllerURL}
	for k, v := range s.hostStatus(hostID, pre) {
		status[k] = v
	}
	reply(w, 200, status)
}
func (s *Service) vms(w http.ResponseWriter, r *http.Request) {
	v, err := s.engine.List(r.Context())
	if err != nil {
		fail(w, 503, "VM inventory unavailable")
		return
	}
	managed := s.clusterManagedVMs(r.Context())
	rows := make([]consoleVM, len(v))
	for i, vm := range v {
		rows[i] = consoleVM{VM: vm, ClusterManaged: managed[vm.ID]}
	}
	reply(w, 200, rows)
}
func (s *Service) power(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID string `json:"request_id"`
		Action    string `json:"action"`
	}
	if !decode(w, r, &v) {
		return
	}
	if !validID.MatchString(v.RequestID) || (v.Action != "start" && v.Action != "shutdown" && v.Action != "force-stop") {
		fail(w, 400, "invalid request_id or action")
		return
	}
	op, err := s.engine.Power(r.Context(), v.RequestID, r.PathValue("id"), v.Action)
	if err != nil {
		fail(w, 409, "VM action refused: "+err.Error())
		return
	}
	reply(w, 202, op)
}
func (s *Service) deployments(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []vmhost.Operation{}
	for _, v := range s.operations {
		out = append(out, v.Operation)
	}
	reply(w, 200, out)
}
func (s *Service) operation(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	v, ok := s.operations[r.PathValue("id")]
	s.mu.Unlock()
	if !ok {
		fail(w, 404, "deployment not found")
		return
	}
	reply(w, 200, v.Operation)
}
func (s *Service) deploy(w http.ResponseWriter, r *http.Request) {
	var v DeployRequest
	if !decode(w, r, &v) {
		return
	}
	if v.CPUs == 0 {
		v.CPUs = 2
	}
	if v.MemoryMiB == 0 {
		v.MemoryMiB = 4096
	}
	if v.DiskGiB == 0 {
		v.DiskGiB = 32
	}
	if err := s.validate(v); err != nil {
		fail(w, 400, err.Error())
		return
	}
	data, _ := json.Marshal(v)
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.operations[v.RequestID]; ok {
		if old.Digest != digest {
			fail(w, 409, "request_id already used with different deployment settings")
			return
		}
		s.start(v.RequestID)
		reply(w, 202, old.Operation)
		return
	}
	if _, err := os.Lstat(filepath.Join(s.cfg.DataDir, "recovery-preparation.json")); !os.IsNotExist(err) {
		fail(w, 409, "this host is being prepared to recover a Controller; finish that recovery first")
		return
	}
	if hasAgentState(s.cfg.AgentStateDir) {
		fail(w, 409, "this host is already managed by a Controller or is joining one; it cannot deploy another")
		return
	}
	if len(s.operations) > 0 {
		fail(w, 409, "this host already has a Controller deployment; finish or recover that deployment first")
		return
	}
	cert, key, err := deploymentTLS(v)
	if err != nil {
		fail(w, 400, "the network settings are invalid, or the Controller certificate could not be created")
		return
	}
	if err = vmhost.Validate(specFor(v, cert, key)); err != nil {
		fail(w, 400, err.Error())
		return
	}
	op := vmhost.Operation{ID: v.RequestID, Kind: "deploy", Status: "running", Stage: "queued", Progress: 0}
	s.operations[v.RequestID] = deployment{Operation: op, Request: v, Digest: digest, Certificate: cert, Key: key}
	if err = s.persist(); err != nil {
		delete(s.operations, v.RequestID)
		fail(w, 500, "the deployment could not be saved on this host")
		return
	}
	s.start(v.RequestID)
	reply(w, 202, op)
}
func (s *Service) validate(v DeployRequest) error {
	if !validID.MatchString(v.RequestID) {
		return errors.New("request_id must contain 8–64 letters, digits, underscores or hyphens")
	}
	if v.Bridge != s.cfg.Engine.Bridge || v.StorageDir != s.cfg.Engine.StorageDir || v.Bridge == "" || v.StorageDir == "" {
		return errors.New("select a configured bridge and storage")
	}
	if strings.TrimSpace(v.SiteName) == "" || len(v.SiteName) > 200 {
		return errors.New("Site name is required (maximum 200 bytes)")
	}
	return nil
}

func (s *Service) retry(w http.ResponseWriter, r *http.Request) {
	var v struct{}
	if !decode(w, r, &v) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := r.PathValue("id")
	d, ok := s.operations[id]
	if !ok {
		fail(w, 404, "deployment not found")
		return
	}
	s.start(id)
	reply(w, 202, d.Operation)
}
