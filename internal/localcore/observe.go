// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/version"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	clusterHostsFetchTimeout = 4 * time.Second
	clusterHostsConcurrency  = 8
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		// Local host & cluster observation routes.
		m.HandleFunc("GET /api/local/v1/cluster/hosts", s.auth(s.clusterHosts))
		m.HandleFunc("GET /api/local/v1/host/inventory", s.auth(s.hostInventory))
		m.HandleFunc("GET /api/local/v1/host/hardware", s.auth(s.hostHardware))
		m.HandleFunc("GET /api/local/v1/host/stats", s.auth(s.hostStats))
		m.HandleFunc("GET /api/local/v1/host/app-usage", s.auth(s.hostAppUsage))
		m.HandleFunc("GET /api/local/v1/host/app-processes", s.auth(s.hostAppProcesses))
		m.HandleFunc("GET /api/local/v1/vms/{id}/stats", s.auth(s.vmStats))

		// Master-relayed per-host observation routes.
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/host", s.auth(s.clusterHostSummary))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/inventory", s.auth(s.clusterHostInventory))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/hardware", s.auth(s.clusterHostHardware))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/stats", s.auth(s.clusterHostStats))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/app-usage", s.auth(s.clusterHostAppUsage))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/app-processes", s.auth(s.clusterHostAppProcesses))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/apps/{app_id}/stats", s.auth(s.clusterHostAppStats))

		// Master-relayed per-host management/access/logs/diagnostics/updates routes.
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/logs", s.auth(s.clusterHostLogs))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/ssh", s.auth(s.clusterHostSSH))
		m.HandleFunc("PUT /api/local/v1/cluster/hosts/{host_id}/ssh", s.auth(s.clusterHostPutSSH))
		m.HandleFunc("PUT /api/local/v1/cluster/hosts/{host_id}/hostname", s.auth(s.clusterHostPutHostname))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/management-network", s.auth(s.clusterHostManagementNetwork))
		m.HandleFunc("POST /api/local/v1/cluster/hosts/{host_id}/management-network", s.auth(s.clusterHostChangeManagementNetwork))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/updates", s.auth(s.clusterHostUpdates))
		m.HandleFunc("POST /api/local/v1/cluster/hosts/{host_id}/updates/check", s.auth(s.clusterHostCheckUpdates))
		m.HandleFunc("POST /api/local/v1/cluster/hosts/{host_id}/updates/apply", s.auth(s.clusterHostApplyUpdate))
		m.HandleFunc("POST /api/local/v1/cluster/hosts/{host_id}/updates/activate", s.auth(s.clusterHostActivateUpdate))
		m.HandleFunc("POST /api/local/v1/cluster/hosts/{host_id}/updates/rollback", s.auth(s.clusterHostRollbackUpdate))
		m.HandleFunc("POST /api/local/v1/cluster/hosts/{host_id}/updates/cancel", s.auth(s.clusterHostCancelUpdate))
		m.HandleFunc("PUT /api/local/v1/cluster/hosts/{host_id}/updates/settings", s.auth(s.clusterHostUpdateSettings))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/updates/media", s.auth(s.clusterHostUpdateMedia))
		m.HandleFunc("POST /api/local/v1/cluster/hosts/{host_id}/updates/import", s.auth(s.clusterHostImportUpdate))
		m.HandleFunc("POST /api/local/v1/cluster/hosts/{host_id}/updates/components/{id}/fetch", s.auth(s.clusterHostFetchComponent))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/updates/operations/{id}", s.auth(s.clusterHostUpdateOperation))
		m.HandleFunc("POST /api/local/v1/cluster/hosts/{host_id}/operations/diagnostics", s.auth(s.clusterHostCreateDiagnostics))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/operations/diagnostics/{diagnostic_id}", s.auth(s.clusterHostGetDiagnostics))
		m.HandleFunc("POST /api/local/v1/cluster/hosts/{host_id}/diagnostics", s.auth(s.clusterHostCreateDiagnostics))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/diagnostics/{diagnostic_id}", s.auth(s.clusterHostGetDiagnostics))
	})

	// Member-side authenticated peer proxy handlers (/api/v1/cluster/host-proxy/...).
	registerPeerProxyRoutes(func(s *Service, m *http.ServeMux) {
		handlePeerProxy(m, http.MethodGet, "/host", s.host)
		handlePeerProxy(m, http.MethodGet, "/logs", s.logs)
		handlePeerProxy(m, http.MethodGet, "/ssh", s.ssh)
		handlePeerProxy(m, http.MethodPut, "/ssh", s.putSSH)
		handlePeerProxy(m, http.MethodPut, "/hostname", s.putHostname)
		handlePeerProxy(m, http.MethodGet, "/management-network", s.managementNetwork)
		handlePeerProxy(m, http.MethodPost, "/management-network", s.changeManagementNetwork)
		handlePeerProxy(m, http.MethodGet, "/updates", s.updates)
		handlePeerProxy(m, http.MethodPost, "/updates/check", s.checkUpdates)
		handlePeerProxy(m, http.MethodPost, "/updates/apply", s.applyUpdate)
		handlePeerProxy(m, http.MethodPost, "/updates/activate", s.activateUpdate())
		handlePeerProxy(m, http.MethodPost, "/updates/rollback", s.rollbackUpdate())
		handlePeerProxy(m, http.MethodPost, "/updates/cancel", s.cancelUpdate())
		handlePeerProxy(m, http.MethodPut, "/updates/settings", s.updateSettings)
		handlePeerProxy(m, http.MethodGet, "/updates/media", s.updateMedia)
		handlePeerProxy(m, http.MethodPost, "/updates/import", s.importUpdate)
		handlePeerProxy(m, http.MethodPost, "/updates/components/{id}/fetch", s.fetchComponent)
		handlePeerProxy(m, http.MethodGet, "/updates/operations/{id}", s.updateOperation)
		handlePeerProxy(m, http.MethodPost, "/operations/diagnostics", s.serveLocalDiagnosticsCreate)
		handlePeerProxy(m, http.MethodGet, "/operations/diagnostics/{diagnostic_id}", s.serveLocalDiagnosticsGet)
	})
}

func findClusterMember(membership protocol.ClusterMembership, hostID string) (protocol.ClusterMember, bool) {
	if hostID == "" {
		return protocol.ClusterMember{}, false
	}
	for _, m := range membership.Members {
		if m.HostID == hostID && m.Status != "ejected" {
			return m, true
		}
	}
	return protocol.ClusterMember{}, false
}

// clusterHostRow is one row of GET /api/local/v1/cluster/hosts.
type clusterHostRow struct {
	ID               string              `json:"id"`
	ClusterID        string              `json:"cluster_id"`
	Hostname         string              `json:"hostname"`
	Role             string              `json:"role"`
	Status           string              `json:"status"`
	Maintenance      bool                `json:"maintenance"`
	MaintenanceSince time.Time           `json:"maintenance_since"`
	Power            *protocol.HostPower `json:"power,omitempty"`
	PeerOrigin       string              `json:"peer_origin"`
	Address          string              `json:"address"`
	JoinedAt         time.Time           `json:"joined_at"`
	Connection       string              `json:"connection"`
	ObservedAt       *time.Time          `json:"observed_at,omitempty"`
	ObservationError string              `json:"observation_error,omitempty"`
	Inventory        *protocol.Inventory `json:"inventory,omitempty"`
}

func memberAddress(peerOrigin string, inv *protocol.Inventory) string {
	if peerOrigin != "" {
		if u, err := url.Parse(peerOrigin); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if inv != nil {
		for _, nic := range inv.NICs {
			if nic.Name == "br0" {
				for _, a := range nic.Addresses {
					if p, err := netip.ParsePrefix(a); err == nil {
						return p.Addr().String()
					}
					if a != "" {
						return strings.Split(a, "/")[0]
					}
				}
			}
		}
		for _, nic := range inv.NICs {
			for _, a := range nic.Addresses {
				if p, err := netip.ParsePrefix(a); err == nil {
					return p.Addr().String()
				}
				if a != "" {
					return strings.Split(a, "/")[0]
				}
			}
		}
	}
	return ""
}

func sanitizeInventory(inv *protocol.Inventory) *protocol.Inventory {
	if inv == nil {
		return nil
	}
	cp := *inv
	cp.Managed = nil
	if cp.NICs == nil {
		cp.NICs = []protocol.NIC{}
	}
	if cp.Disks == nil {
		cp.Disks = []protocol.Disk{}
	}
	if cp.VMs == nil {
		cp.VMs = []protocol.VM{}
	}
	if cp.Checks == nil {
		cp.Checks = []protocol.Check{}
	}
	if cp.CPUModels == nil {
		cp.CPUModels = []string{}
	}
	if cp.Virtualization == nil {
		cp.Virtualization = []string{}
	}
	return &cp
}

func (s *Service) localInventory() (*protocol.Inventory, error) {
	if inv := agent.LastInventory(s.cfg.AgentStateDir); inv != nil {
		return sanitizeInventory(inv), nil
	}
	base, err := agent.HostInventory()
	if err != nil {
		return nil, err
	}
	nics, _ := hostNICs()
	if nics == nil {
		nics = []protocol.NIC{}
	}
	mgmt, _ := vmhost.ReadManagementNetworkStatus(s.cfg.AgentStateDir)
	inv := &protocol.Inventory{
		ObservedAt:        time.Now().UTC(),
		Hostname:          base.Hostname,
		CPUModel:          base.CPUModel,
		CPUCount:          base.CPUs,
		MemoryBytes:       base.MemoryBytes,
		OSVersion:         "Nex Core " + version.Display(),
		AgentVersion:      version.Version,
		UptimeSeconds:     base.UptimeSeconds,
		NICs:              nics,
		ManagementNetwork: mgmt,
	}
	return sanitizeInventory(inv), nil
}

// clusterHosts implements GET /api/local/v1/cluster/hosts on the cluster master.
func (s *Service) clusterHosts(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	active := make([]protocol.ClusterMember, 0, len(membership.Members))
	for _, m := range membership.Members {
		if m.Status == "ejected" {
			continue
		}
		active = append(active, m)
	}
	rows := make([]clusterHostRow, len(active))
	sem := make(chan struct{}, clusterHostsConcurrency)
	var wg sync.WaitGroup
	for i, m := range active {
		role := "member"
		if m.HostID == membership.MasterHostID {
			role = "master"
		}
		rows[i] = clusterHostRow{
			ID:               m.HostID,
			ClusterID:        membership.ClusterID,
			Hostname:         m.Hostname,
			Role:             role,
			Status:           m.Status,
			Maintenance:      m.Maintenance,
			MaintenanceSince: m.MaintenanceSince,
			Power:            m.Power,
			PeerOrigin:       m.PeerOrigin,
			Address:          memberAddress(m.PeerOrigin, nil),
			JoinedAt:         m.ObservedAt,
			Connection:       "unknown",
		}
		if m.HostID == a.store.State.HostID {
			inv, err := s.localInventory()
			if err != nil {
				rows[i].Connection = "unknown"
				rows[i].ObservationError = err.Error()
			} else {
				obs := inv.ObservedAt
				rows[i].Connection = "fresh"
				rows[i].ObservedAt = &obs
				rows[i].Inventory = inv
				if rows[i].Hostname == "" {
					rows[i].Hostname = inv.Hostname
				}
				if rows[i].Address == "" {
					rows[i].Address = memberAddress(m.PeerOrigin, inv)
				}
			}
			continue
		}
		wg.Add(1)
		go func(idx int, member protocol.ClusterMember) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(r.Context(), clusterHostsFetchTimeout)
			defer cancel()
			status, _, body, err := agent.PeerHostObservation(ctx, a.store, member.HostID, "inventory", "")
			if err != nil {
				rows[idx].Connection = "unreachable"
				rows[idx].ObservationError = err.Error()
				return
			}
			if status != http.StatusOK {
				rows[idx].Connection = "unreachable"
				rows[idx].ObservationError = strings.TrimSpace(string(body))
				if rows[idx].ObservationError == "" {
					rows[idx].ObservationError = http.StatusText(status)
				}
				return
			}
			var inv protocol.Inventory
			if err := json.Unmarshal(body, &inv); err != nil {
				rows[idx].Connection = "unknown"
				rows[idx].ObservationError = "the host sent an unreadable inventory"
				return
			}
			clean := sanitizeInventory(&inv)
			obs := clean.ObservedAt
			rows[idx].Connection = "fresh"
			rows[idx].ObservedAt = &obs
			rows[idx].Inventory = clean
			if rows[idx].Hostname == "" {
				rows[idx].Hostname = clean.Hostname
			}
			if rows[idx].Address == "" {
				rows[idx].Address = memberAddress(member.PeerOrigin, clean)
			}
		}(i, m)
	}
	wg.Wait()
	slices.SortFunc(rows, func(a, b clusterHostRow) int {
		aMaster := a.Role == "master"
		bMaster := b.Role == "master"
		if aMaster != bMaster {
			if aMaster {
				return -1
			}
			return 1
		}
		if a.Hostname != b.Hostname {
			if a.Hostname < b.Hostname {
				return -1
			}
			return 1
		}
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	reply(w, http.StatusOK, rows)
}

func (s *Service) currentStore() *agent.Store {
	handoffAgents.Lock()
	defer handoffAgents.Unlock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	if err != nil || a == nil {
		return nil
	}
	return a.store
}

func (s *Service) localHostID() string {
	if store := s.currentStore(); store != nil {
		return store.State.HostID
	}
	return ""
}

func (s *Service) runLocalStatsHandler(ctx context.Context, path, rawQuery string) (int, []byte) {
	store := s.currentStore()
	u := &url.URL{Path: path, RawQuery: rawQuery}
	req := (&http.Request{Method: http.MethodGet, URL: u}).WithContext(ctx)
	rec := httptest.NewRecorder()
	agent.StatsHandler(s.cfg.AgentStateDir, store).ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// hostInventory implements GET /api/local/v1/host/inventory.
func (s *Service) hostInventory(w http.ResponseWriter, r *http.Request) {
	inv, err := s.localInventory()
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "this host has not finished reading its hardware and VMs yet; try again shortly")
		return
	}
	reply(w, http.StatusOK, inv)
}

// hostHardware implements GET /api/local/v1/host/hardware.
func (s *Service) hostHardware(w http.ResponseWriter, r *http.Request) {
	extendDeadlines(w, 0, 45*time.Second)
	status, body := s.runLocalStatsHandler(r.Context(), "/hardware", "")
	writeHardwareReply(w, status, body, s.localHostID())
}

func writeHardwareReply(w http.ResponseWriter, status int, body []byte, hostID string) {
	if status != http.StatusOK {
		writeObservedError(w, status, body, "hardware report unavailable")
		return
	}
	var hw protocol.HostHardware
	if err := json.Unmarshal(body, &hw); err != nil {
		fail(w, http.StatusBadGateway, "malformed hardware report")
		return
	}
	if hostID != "" {
		hw.HostID = hostID
	}
	reply(w, http.StatusOK, hw)
}

// hostStats implements GET /api/local/v1/host/stats?range=.
func (s *Service) hostStats(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	if _, ok := protocol.StatsRanges[rng]; !ok {
		fail(w, http.StatusBadRequest, "range must be live, 10m, 24h, 30d or 1y")
		return
	}
	q := url.Values{"object": {"host"}, "range": {rng}}.Encode()
	status, body := s.runLocalStatsHandler(r.Context(), "/stats", q)
	hostID := s.localHostID()
	writeStatsReply(w, status, body, "host", hostID, hostID)
}

func writeStatsReply(w http.ResponseWriter, status int, body []byte, object, id, hostID string) {
	if status != http.StatusOK {
		if status == http.StatusNotFound {
			label := map[string]string{"vm": "VM", "host": "host", "app": "application"}[object]
			if label == "" {
				label = object
			}
			fail(w, http.StatusNotFound, "the host has no usage history for this "+label)
			return
		}
		writeObservedError(w, status, body, "usage history unavailable")
		return
	}
	var hist protocol.StatsHistory
	if err := json.Unmarshal(body, &hist); err != nil {
		fail(w, http.StatusBadGateway, "malformed usage history")
		return
	}
	if id != "" {
		hist.ID = id
	}
	if hostID != "" {
		hist.HostID = hostID
	}
	if hist.Series == nil {
		hist.Series = []protocol.StatsSeries{}
	}
	reply(w, http.StatusOK, hist)
}

// hostAppUsage implements GET /api/local/v1/host/app-usage.
func (s *Service) hostAppUsage(w http.ResponseWriter, r *http.Request) {
	status, body := s.runLocalStatsHandler(r.Context(), "/app-usage", "")
	writeAppUsageReply(w, status, body, s.localHostID())
}

func writeAppUsageReply(w http.ResponseWriter, status int, body []byte, hostID string) {
	if status == http.StatusNotFound {
		reply(w, http.StatusOK, protocol.AppsUsage{
			HostID:     hostID,
			Containers: []protocol.AppContainerUsage{},
			Volumes:    []protocol.AppVolumeUsage{},
		})
		return
	}
	if status != http.StatusOK {
		writeObservedError(w, status, body, "application usage unavailable")
		return
	}
	var usage protocol.AppsUsage
	if err := json.Unmarshal(body, &usage); err != nil {
		fail(w, http.StatusBadGateway, "malformed application usage")
		return
	}
	if hostID != "" {
		usage.HostID = hostID
	}
	if usage.Containers == nil {
		usage.Containers = []protocol.AppContainerUsage{}
	}
	if usage.Volumes == nil {
		usage.Volumes = []protocol.AppVolumeUsage{}
	}
	reply(w, http.StatusOK, usage)
}

// hostAppProcesses implements GET /api/local/v1/host/app-processes?task=.
func (s *Service) hostAppProcesses(w http.ResponseWriter, r *http.Request) {
	task := r.URL.Query().Get("task")
	if !protocol.ValidAppTask(task) {
		fail(w, http.StatusBadRequest, "task must be the task ID of an application copy")
		return
	}
	q := url.Values{"task": {task}}.Encode()
	status, body := s.runLocalStatsHandler(r.Context(), "/app-processes", q)
	writeAppProcessesReply(w, status, body, s.localHostID())
}

func writeAppProcessesReply(w http.ResponseWriter, status int, body []byte, hostID string) {
	if status == http.StatusNotFound {
		fail(w, http.StatusNotFound, "that copy is not running on this host now")
		return
	}
	if status != http.StatusOK {
		writeObservedError(w, status, body, "application processes unavailable")
		return
	}
	var procs protocol.AppProcesses
	if err := json.Unmarshal(body, &procs); err != nil {
		fail(w, http.StatusBadGateway, "malformed application processes")
		return
	}
	if hostID != "" {
		procs.HostID = hostID
	}
	if procs.Processes == nil {
		procs.Processes = []protocol.AppProcess{}
	}
	reply(w, http.StatusOK, procs)
}

// vmStats implements GET /api/local/v1/vms/{id}/stats?range=. On the cluster master, a VM owned
// by a cluster member is routed over mTLS to that member's observation handler.
func (s *Service) vmStats(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	if _, ok := protocol.StatsRanges[rng]; !ok {
		fail(w, http.StatusBadRequest, "range must be live, 10m, 24h, 30d or 1y")
		return
	}
	vmID := r.PathValue("id")
	if vmID == "" {
		fail(w, http.StatusBadRequest, "VM id is required")
		return
	}
	q := url.Values{"object": {"vm"}, "id": {vmID}, "range": {rng}}.Encode()
	if a, ownerHostID, ok := s.resolveRemoteVMOwner(vmID); ok {
		extendDeadlines(w, 0, 45*time.Second)
		status, _, body, err := agent.PeerHostObservation(r.Context(), a.store, ownerHostID, "stats", q)
		if err != nil {
			if err == agent.ErrClusterCommandNotFound {
				fail(w, http.StatusNotFound, "cluster member not found")
				return
			}
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		writeStatsReply(w, status, body, "vm", vmID, ownerHostID)
		return
	}
	status, body := s.runLocalStatsHandler(r.Context(), "/stats", q)
	if status == http.StatusBadRequest {
		// Non-UUID unknown VM IDs answer 404 rather than 400 to match Controller/Commander.
		fail(w, http.StatusNotFound, "the host has no usage history for this VM")
		return
	}
	writeStatsReply(w, status, body, "vm", vmID, s.localHostID())
}

// Member observations relayed by the master

func (s *Service) clusterMemberTarget(w http.ResponseWriter, r *http.Request) (*runningAgent, string, bool) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return nil, "", false
	}
	hostID := r.PathValue("host_id")
	if _, found := findClusterMember(membership, hostID); !found {
		fail(w, http.StatusNotFound, "host not found")
		return nil, "", false
	}
	return a, hostID, true
}

func (s *Service) clusterHostInventory(w http.ResponseWriter, r *http.Request) {
	a, hostID, ok := s.clusterMemberTarget(w, r)
	if !ok {
		return
	}
	if hostID == a.store.State.HostID {
		s.hostInventory(w, r)
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	status, _, body, err := agent.PeerHostObservation(r.Context(), a.store, hostID, "inventory", "")
	if err != nil {
		if err == agent.ErrClusterCommandNotFound {
			fail(w, http.StatusNotFound, "host not found")
			return
		}
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	if status != http.StatusOK {
		writeObservedError(w, status, body, "member inventory unavailable")
		return
	}
	var inv protocol.Inventory
	if err := json.Unmarshal(body, &inv); err != nil {
		fail(w, http.StatusBadGateway, "the host sent an unreadable inventory")
		return
	}
	reply(w, http.StatusOK, sanitizeInventory(&inv))
}

func (s *Service) clusterHostHardware(w http.ResponseWriter, r *http.Request) {
	a, hostID, ok := s.clusterMemberTarget(w, r)
	if !ok {
		return
	}
	if hostID == a.store.State.HostID {
		s.hostHardware(w, r)
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	status, _, body, err := agent.PeerHostObservation(r.Context(), a.store, hostID, "hardware", "")
	if err != nil {
		if err == agent.ErrClusterCommandNotFound {
			fail(w, http.StatusNotFound, "host not found")
			return
		}
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeHardwareReply(w, status, body, hostID)
}

func (s *Service) clusterHostStats(w http.ResponseWriter, r *http.Request) {
	a, hostID, ok := s.clusterMemberTarget(w, r)
	if !ok {
		return
	}
	rng := r.URL.Query().Get("range")
	if _, valid := protocol.StatsRanges[rng]; !valid {
		fail(w, http.StatusBadRequest, "range must be live, 10m, 24h, 30d or 1y")
		return
	}
	if hostID == a.store.State.HostID {
		s.hostStats(w, r)
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	q := url.Values{"object": {"host"}, "range": {rng}}.Encode()
	status, _, body, err := agent.PeerHostObservation(r.Context(), a.store, hostID, "stats", q)
	if err != nil {
		if err == agent.ErrClusterCommandNotFound {
			fail(w, http.StatusNotFound, "host not found")
			return
		}
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeStatsReply(w, status, body, "host", hostID, hostID)
}

func (s *Service) clusterHostAppUsage(w http.ResponseWriter, r *http.Request) {
	a, hostID, ok := s.clusterMemberTarget(w, r)
	if !ok {
		return
	}
	if hostID == a.store.State.HostID {
		s.hostAppUsage(w, r)
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	status, _, body, err := agent.PeerHostObservation(r.Context(), a.store, hostID, "app-usage", "")
	if err != nil {
		if err == agent.ErrClusterCommandNotFound {
			fail(w, http.StatusNotFound, "host not found")
			return
		}
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeAppUsageReply(w, status, body, hostID)
}

func (s *Service) clusterHostAppProcesses(w http.ResponseWriter, r *http.Request) {
	a, hostID, ok := s.clusterMemberTarget(w, r)
	if !ok {
		return
	}
	task := r.URL.Query().Get("task")
	if !protocol.ValidAppTask(task) {
		fail(w, http.StatusBadRequest, "task must be the task ID of an application copy")
		return
	}
	if hostID == a.store.State.HostID {
		s.hostAppProcesses(w, r)
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	q := url.Values{"task": {task}}.Encode()
	status, _, body, err := agent.PeerHostObservation(r.Context(), a.store, hostID, "app-processes", q)
	if err != nil {
		if err == agent.ErrClusterCommandNotFound {
			fail(w, http.StatusNotFound, "host not found")
			return
		}
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeAppProcessesReply(w, status, body, hostID)
}

func (s *Service) clusterHostAppStats(w http.ResponseWriter, r *http.Request) {
	a, hostID, ok := s.clusterMemberTarget(w, r)
	if !ok {
		return
	}
	appID := r.PathValue("app_id")
	if !protocol.ValidAppID(appID) {
		fail(w, http.StatusNotFound, "application not found")
		return
	}
	rng := r.URL.Query().Get("range")
	if _, valid := protocol.StatsRanges[rng]; !valid {
		fail(w, http.StatusBadRequest, "range must be live, 10m, 24h, 30d or 1y")
		return
	}
	if rng == "live" {
		fail(w, http.StatusBadRequest, "applications have no realtime history; use 10m, 24h, 30d or 1y")
		return
	}
	stackName := protocol.Application{ID: appID}.StackName()
	q := url.Values{"object": {"app"}, "id": {stackName}, "range": {rng}}.Encode()
	if hostID == a.store.State.HostID {
		status, body := s.runLocalStatsHandler(r.Context(), "/stats", q)
		writeStatsReply(w, status, body, "app", appID, hostID)
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	status, _, body, err := agent.PeerHostObservation(r.Context(), a.store, hostID, "stats", q)
	if err != nil {
		if err == agent.ErrClusterCommandNotFound {
			fail(w, http.StatusNotFound, "host not found")
			return
		}
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeStatsReply(w, status, body, "app", appID, hostID)
}

// Member proxy routes relayed by the master

func (s *Service) relayMember(w http.ResponseWriter, r *http.Request, local http.HandlerFunc, subpath string, timeout time.Duration) {
	a, hostID, ok := s.clusterMemberTarget(w, r)
	if !ok {
		return
	}
	if timeout > 0 {
		extendDeadlines(w, timeout, timeout+15*time.Second)
	}
	if hostID == a.store.State.HostID {
		local(w, r)
		return
	}
	s.forwardPeerProxy(w, r, a, hostID, subpath, timeout)
}

func (s *Service) clusterHostSummary(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.host, "host", 30*time.Second)
}
func (s *Service) clusterHostLogs(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.logs, "logs", 30*time.Second)
}
func (s *Service) clusterHostSSH(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.ssh, "ssh", 30*time.Second)
}
func (s *Service) clusterHostPutSSH(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.putSSH, "ssh", 30*time.Second)
}
func (s *Service) clusterHostPutHostname(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.putHostname, "hostname", 30*time.Second)
}
func (s *Service) clusterHostManagementNetwork(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.managementNetwork, "management-network", 30*time.Second)
}
func (s *Service) clusterHostChangeManagementNetwork(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.changeManagementNetwork, "management-network", 150*time.Second)
}
func (s *Service) clusterHostUpdates(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.updates, "updates", 30*time.Second)
}
func (s *Service) clusterHostCheckUpdates(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.checkUpdates, "updates/check", 150*time.Second)
}
func (s *Service) clusterHostApplyUpdate(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.applyUpdate, "updates/apply", 150*time.Second)
}
func (s *Service) clusterHostActivateUpdate(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.activateUpdate(), "updates/activate", 150*time.Second)
}
func (s *Service) clusterHostRollbackUpdate(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.rollbackUpdate(), "updates/rollback", 150*time.Second)
}
func (s *Service) clusterHostCancelUpdate(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.cancelUpdate(), "updates/cancel", 60*time.Second)
}
func (s *Service) clusterHostUpdateSettings(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.updateSettings, "updates/settings", 30*time.Second)
}
func (s *Service) clusterHostUpdateMedia(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.updateMedia, "updates/media", 60*time.Second)
}
func (s *Service) clusterHostImportUpdate(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.importUpdate, "updates/import", 150*time.Second)
}
func (s *Service) clusterHostFetchComponent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.relayMember(w, r, s.fetchComponent, "updates/components/"+url.PathEscape(id)+"/fetch", 150*time.Second)
}
func (s *Service) clusterHostUpdateOperation(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.relayMember(w, r, s.updateOperation, "updates/operations/"+url.PathEscape(id), 30*time.Second)
}
func (s *Service) clusterHostCreateDiagnostics(w http.ResponseWriter, r *http.Request) {
	s.relayMember(w, r, s.serveLocalDiagnosticsCreate, "operations/diagnostics", 90*time.Second)
}
func (s *Service) clusterHostGetDiagnostics(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("diagnostic_id")
	s.relayMember(w, r, s.serveLocalDiagnosticsGet, "operations/diagnostics/"+url.PathEscape(id), 60*time.Second)
}

func (s *Service) serveLocalDiagnosticsCreate(w http.ResponseWriter, r *http.Request) {
	if !strictDiagnosticsRequest(w, r) {
		return
	}
	req := r.Clone(r.Context())
	u := *r.URL
	u.Path = "/operations/diagnostics"
	req.URL = &u
	agent.OperationsHandler(s.cfg.AgentStateDir).ServeHTTP(w, req)
}

func (s *Service) serveLocalDiagnosticsGet(w http.ResponseWriter, r *http.Request) {
	req := r.Clone(r.Context())
	u := *r.URL
	u.Path = "/operations/diagnostics/" + r.PathValue("diagnostic_id")
	req.URL = &u
	agent.OperationsHandler(s.cfg.AgentStateDir).ServeHTTP(w, req)
}

func writeObservedError(w http.ResponseWriter, status int, body []byte, fallback string) {
	if status < 400 || status >= 600 {
		status = http.StatusBadGateway
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && json.Valid(trimmed) {
		var obj map[string]any
		if json.Unmarshal(trimmed, &obj) == nil {
			if _, hasErr := obj["error"]; hasErr {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = w.Write(trimmed)
				return
			}
		}
	}
	msg := strings.TrimSpace(string(trimmed))
	if msg == "" {
		msg = fallback
	}
	fail(w, status, msg)
}
