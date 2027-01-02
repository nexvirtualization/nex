// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("GET /api/local/v1/cluster/vms", s.auth(s.clusterVMsList))
		m.HandleFunc("GET /api/local/v1/cluster/vms/{id}", s.auth(s.clusterVMDetail))
		m.HandleFunc("GET /api/local/v1/cluster/vm-placement", s.auth(s.clusterVMPlacement))
		m.HandleFunc("POST /api/local/v1/cluster/vms", s.auth(s.clusterVMCreate))
		m.HandleFunc("PUT /api/local/v1/cluster/vms/{id}", s.auth(s.clusterVMUpdate))
		m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/edit-check", s.auth(s.clusterVMEditCheck))
		m.HandleFunc("DELETE /api/local/v1/cluster/vms/{id}", s.auth(s.clusterVMDelete))
		m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/media", s.auth(s.clusterVMMedia))
		m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/clone", s.auth(s.clusterVMClone))
		m.HandleFunc("GET /api/local/v1/vms/{id}/backup-capacity", s.auth(s.vmBackupCapacity))
	})
}

type clusterVMView struct {
	ID                string                          `json:"id"`
	ClusterID         string                          `json:"cluster_id"`
	HostID            string                          `json:"host_id"`
	Hostname          string                          `json:"hostname"`
	Name              string                          `json:"name"`
	Role              string                          `json:"role"`
	Protected         bool                            `json:"protected"`
	State             string                          `json:"state"`
	Freshness         string                          `json:"freshness"`
	RecordState       string                          `json:"record_state"`
	Spec              protocol.VMCreateSpec           `json:"spec"`
	CreateOperationID string                          `json:"create_operation_id,omitempty"`
	ObservedAt        *time.Time                      `json:"observed_at,omitempty"`
	Guest             *protocol.GuestInfo             `json:"guest,omitempty"`
	Usage             *protocol.VMUsage               `json:"usage,omitempty"`
	DetectedOS        *protocol.DetectedOS            `json:"detected_os,omitempty"`
	PendingMigration  *protocol.ClusterVMMigration    `json:"pending_migration,omitempty"`
	LastMigration     *agent.ClusterVMLastMigration   `json:"last_migration,omitempty"`
	PendingUpdate     *agent.ClusterVMPendingUpdate   `json:"pending_update,omitempty"`
	PendingRecovery   *agent.ClusterVMPendingRecovery `json:"pending_recovery,omitempty"`
	SnapshotCount     int                             `json:"snapshot_count,omitempty"`
	RetainedOriginals bool                            `json:"retained_originals,omitempty"`
	SourceClusterID   string                          `json:"source_cluster_id,omitempty"`
}

type vmPlacementHost struct {
	HostID      string `json:"host_id"`
	Hostname    string `json:"hostname"`
	Role        string `json:"role"`
	Status      string `json:"status"`
	Maintenance bool   `json:"maintenance"`
	Blocker     string `json:"blocker,omitempty"`
}

type vmPlacementStorage struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Kind           string   `json:"kind"`
	HostID         string   `json:"host_id"`
	Shared         bool     `json:"shared"`
	ReadyHostIDs   []string `json:"ready_host_ids"`
	TotalBytes     *uint64  `json:"total_bytes,omitempty"`
	AvailableBytes *uint64  `json:"available_bytes,omitempty"`
}

type vmPlacementNetwork struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Kind         string   `json:"kind"`
	HostID       string   `json:"host_id"`
	ReadyHostIDs []string `json:"ready_host_ids"`
}

type vmPlacementMedia struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	HostID       string   `json:"host_id"`
	StorageID    string   `json:"storage_id"`
	SizeBytes    int64    `json:"size_bytes"`
	ReadyHostIDs []string `json:"ready_host_ids"`
}

type vmPlacementView struct {
	ClusterID    string               `json:"cluster_id"`
	MasterHostID string               `json:"master_host_id"`
	Hosts        []vmPlacementHost    `json:"hosts"`
	Storage      []vmPlacementStorage `json:"storage"`
	Networks     []vmPlacementNetwork `json:"networks"`
	Media        []vmPlacementMedia   `json:"media"`
	Errors       map[string]string    `json:"errors,omitempty"`
}

type vmChangeRequest struct {
	RequestID string `json:"request_id"`
	protocol.VMCreateSpec
}

type vmChangeAnswer struct {
	OperationID string   `json:"operation_id"`
	Kind        string   `json:"kind"`
	Status      string   `json:"status"`
	Error       string   `json:"error,omitempty"`
	VMID        string   `json:"vm_id"`
	HostID      string   `json:"host_id"`
	Warnings    []string `json:"warnings,omitempty"`
}

type vmEditCheckAnswer struct {
	State     string   `json:"state"`
	Running   bool     `json:"running"`
	NeedsStop []string `json:"needs_stop"`
	Refusal   string   `json:"refusal"`
}

type hostLiveObservation struct {
	fresh      bool
	reachable  bool
	observedAt time.Time
	inv        *protocol.Inventory
	err        string
}

const localObservationFreshWindow = 30 * time.Second

func isFreshInventory(inv *protocol.Inventory) bool {
	if inv == nil || inv.ObservedAt.IsZero() {
		return false
	}
	age := time.Since(inv.ObservedAt)
	return age <= localObservationFreshWindow && age >= -5*time.Second
}

func (s *Service) observeHosts(ctx context.Context, a *runningAgent, membership protocol.ClusterMembership, hostIDs []string) map[string]hostLiveObservation {
	out := make(map[string]hostLiveObservation, len(hostIDs))
	self := a.store.State.HostID
	memberByID := make(map[string]protocol.ClusterMember, len(membership.Members))
	for _, m := range membership.Members {
		memberByID[m.HostID] = m
	}

	var mu sync.Mutex
	setObs := func(id string, obs hostLiveObservation) {
		mu.Lock()
		out[id] = obs
		mu.Unlock()
	}
	var wg sync.WaitGroup
	seen := make(map[string]bool, len(hostIDs))
	for _, hostID := range hostIDs {
		if hostID == "" || seen[hostID] {
			continue
		}
		seen[hostID] = true
		if hostID == self {
			inv := agent.LastInventory(s.cfg.AgentStateDir)
			if isFreshInventory(inv) {
				setObs(hostID, hostLiveObservation{fresh: true, reachable: true, observedAt: inv.ObservedAt, inv: inv})
				continue
			}
			// Fallback to direct engine listing when Run has not produced a fresh inventory snapshot.
			if s.engine != nil {
				listCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
				vms, err := s.engine.List(listCtx)
				cancel()
				if err == nil {
					pVMs := make([]protocol.VM, 0, len(vms))
					for _, vm := range vms {
						pVMs = append(pVMs, protocol.VM{ID: vm.ID, Name: vm.Name, State: vm.State})
					}
					setObs(hostID, hostLiveObservation{
						fresh:      true,
						reachable:  true,
						observedAt: time.Now().UTC(),
						inv:        &protocol.Inventory{VMs: pVMs},
					})
					continue
				}
			}
			if inv != nil {
				setObs(hostID, hostLiveObservation{fresh: false, reachable: true, observedAt: inv.ObservedAt, inv: inv})
			} else {
				setObs(hostID, hostLiveObservation{fresh: false, reachable: true})
			}
			continue
		}
		member, ok := memberByID[hostID]
		if !ok || member.Status == "ejected" || member.PeerOrigin == "" {
			setObs(hostID, hostLiveObservation{fresh: false, reachable: false, err: "member peer address is unknown"})
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			status, _, body, err := agent.PeerHostObservation(pCtx, a.store, id, "inventory", "")
			var obs hostLiveObservation
			if err != nil {
				obs = hostLiveObservation{fresh: false, reachable: false, err: err.Error()}
			} else if status != http.StatusOK {
				obs = hostLiveObservation{fresh: false, reachable: false, err: fmt.Sprintf("member returned HTTP %d", status)}
			} else {
				var inv protocol.Inventory
				if jerr := json.Unmarshal(body, &inv); jerr != nil {
					obs = hostLiveObservation{fresh: false, reachable: false, err: "invalid member inventory"}
				} else if isFreshInventory(&inv) {
					obs = hostLiveObservation{fresh: true, reachable: true, observedAt: inv.ObservedAt, inv: &inv}
				} else {
					// A basic fallback inventory (zero ObservedAt) or expired observation proves
					// peer reachability only, not fresh VM state or placement readiness.
					obs = hostLiveObservation{fresh: false, reachable: true, observedAt: inv.ObservedAt, inv: &inv}
				}
			}
			setObs(id, obs)
		}(hostID)
	}
	wg.Wait()
	return out
}

func buildClusterVMView(rec agent.ClusterVMRecordInfo, hostname string, obs hostLiveObservation) clusterVMView {
	state := "unknown"
	freshness := "unknown"
	var observedAt *time.Time
	var guest *protocol.GuestInfo
	var usage *protocol.VMUsage
	retained := false

	if obs.fresh && obs.inv != nil {
		freshness = "fresh"
		t := obs.observedAt
		observedAt = &t
		for _, vm := range obs.inv.VMs {
			if vm.ID == rec.VMID {
				if vm.State != "" {
					state = vm.State
				}
				guest = vm.Guest
				usage = vm.Usage
				break
			}
		}
		retained = obs.inv.Managed != nil && slices.Contains(obs.inv.Managed.RetainedOriginals, rec.VMID)
	} else if !obs.fresh && !obs.observedAt.IsZero() {
		freshness = "stale"
		t := obs.observedAt
		observedAt = &t
	} else if !obs.reachable && obs.err != "" {
		freshness = "unreachable"
	}

	return clusterVMView{
		ID:                rec.VMID,
		ClusterID:         rec.ClusterID,
		HostID:            rec.HostID,
		Hostname:          hostname,
		Name:              rec.Spec.Name,
		Role:              "guest",
		Protected:         false,
		State:             state,
		Freshness:         freshness,
		RecordState:       rec.State,
		Spec:              rec.Spec,
		CreateOperationID: rec.CreateOperationID,
		ObservedAt:        observedAt,
		Guest:             guest,
		Usage:             usage,
		DetectedOS:        rec.DetectedOS,
		PendingMigration:  rec.PendingMigration,
		LastMigration:     rec.LastMigration,
		PendingUpdate:     rec.PendingUpdate,
		PendingRecovery:   rec.PendingRecovery,
		SnapshotCount:     rec.SnapshotCount,
		RetainedOriginals: retained,
		SourceClusterID:   rec.SourceClusterID,
	}
}

func memberHostnames(membership protocol.ClusterMembership) map[string]string {
	out := make(map[string]string, len(membership.Members))
	for _, m := range membership.Members {
		if m.Hostname != "" {
			out[m.HostID] = m.Hostname
		} else {
			out[m.HostID] = m.HostID
		}
	}
	return out
}

func (s *Service) clusterVMsList(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	records, err := agent.ClusterVMRecords(a.store)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "cluster VM state unavailable")
		return
	}
	hostIDs := make([]string, 0, len(records))
	for _, rec := range records {
		hostIDs = append(hostIDs, rec.HostID)
	}
	obs := s.observeHosts(r.Context(), a, membership, hostIDs)
	names := memberHostnames(membership)
	views := make([]clusterVMView, 0, len(records))
	for _, rec := range records {
		views = append(views, buildClusterVMView(rec, names[rec.HostID], obs[rec.HostID]))
	}
	sort.Slice(views, func(i, j int) bool {
		if views[i].Name != views[j].Name {
			return views[i].Name < views[j].Name
		}
		return views[i].ID < views[j].ID
	})
	reply(w, http.StatusOK, views)
}

func (s *Service) clusterVMDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validRequestID(id) {
		fail(w, http.StatusBadRequest, "invalid VM id")
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	rec, found, err := agent.ClusterVMRecordByID(a.store, id)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "cluster VM state unavailable")
		return
	}
	if !found {
		fail(w, http.StatusNotFound, "VM not found")
		return
	}
	obs := s.observeHosts(r.Context(), a, membership, []string{rec.HostID})
	names := memberHostnames(membership)
	reply(w, http.StatusOK, buildClusterVMView(rec, names[rec.HostID], obs[rec.HostID]))
}

func (s *Service) buildPlacement(ctx context.Context, a *runningAgent, membership protocol.ClusterMembership) vmPlacementView {
	out := vmPlacementView{
		ClusterID:    membership.ClusterID,
		MasterHostID: membership.MasterHostID,
		Hosts:        []vmPlacementHost{},
		Storage:      []vmPlacementStorage{},
		Networks:     []vmPlacementNetwork{},
		Media:        []vmPlacementMedia{},
	}
	memberIDs := make([]string, 0, len(membership.Members))
	for _, m := range membership.Members {
		if m.Status == "ejected" {
			continue
		}
		role := "member"
		if m.HostID == membership.MasterHostID {
			role = "master"
		}
		maint := agent.ClusterHostMaintenance(a.store, m.HostID)
		blocker := ""
		if maint {
			blocker = "this host is in maintenance"
		} else if m.Status != "ready" {
			blocker = "this host is not ready (" + m.Status + ")"
		}
		hostname := m.Hostname
		if hostname == "" {
			hostname = m.HostID
		}
		out.Hosts = append(out.Hosts, vmPlacementHost{
			HostID:      m.HostID,
			Hostname:    hostname,
			Role:        role,
			Status:      m.Status,
			Maintenance: maint,
			Blocker:     blocker,
		})
		if m.HostID != a.store.State.HostID && m.Status == "ready" {
			memberIDs = append(memberIDs, m.HostID)
		}
	}
	sort.Slice(out.Hosts, func(i, j int) bool {
		if out.Hosts[i].Hostname != out.Hosts[j].Hostname {
			return out.Hosts[i].Hostname < out.Hosts[j].Hostname
		}
		return out.Hosts[i].HostID < out.Hosts[j].HostID
	})

	masterStorage, masterNetworks, masterMedia, _ := agent.ClusterMasterPlacementResources(ctx, a.store)
	memberObs := s.observeHosts(ctx, a, membership, memberIDs)

	storageByID := map[string]*vmPlacementStorage{}
	addReady := func(list []string, hostID string) []string {
		if hostID == "" || slices.Contains(list, hostID) {
			return list
		}
		return append(list, hostID)
	}
	mergeStorage := func(st protocol.StorageRegistration, defaultHost string) {
		if st.Tombstone || st.ID == "" {
			return
		}
		row, exists := storageByID[st.ID]
		if !exists {
			hostID := st.HostID
			if hostID == "" {
				hostID = defaultHost
			}
			kind := st.Kind
			if kind == "" {
				kind = "local"
			}
			var total *uint64
			if st.Access.TotalBytes > 0 {
				v := st.Access.TotalBytes
				total = &v
			}
			var avail *uint64
			if st.Access.AvailableBytes != nil {
				v := *st.Access.AvailableBytes
				avail = &v
			}
			row = &vmPlacementStorage{
				ID:             st.ID,
				Name:           st.Name,
				Kind:           kind,
				HostID:         hostID,
				Shared:         st.Capabilities.Shared,
				ReadyHostIDs:   []string{},
				TotalBytes:     total,
				AvailableBytes: avail,
			}
			storageByID[st.ID] = row
		}
		if st.Status == "" || st.Status == "ready" || st.Status == "succeeded" {
			owner := st.HostID
			if owner == "" {
				owner = defaultHost
			}
			row.ReadyHostIDs = addReady(row.ReadyHostIDs, owner)
		}
		for _, ma := range st.MemberAccess {
			if ma.Error == "" && ma.Readable && ma.Writable {
				row.ReadyHostIDs = addReady(row.ReadyHostIDs, ma.HostID)
			}
		}
		for _, za := range st.ZFSHostAccess {
			if za.Error == "" && za.Readable && za.Writable {
				row.ReadyHostIDs = addReady(row.ReadyHostIDs, za.HostID)
			}
		}
	}
	for _, st := range masterStorage {
		mergeStorage(st, a.store.State.HostID)
	}

	netByID := map[string]*vmPlacementNetwork{}
	mergeNetwork := func(n protocol.NetworkRegistration, defaultHost string) {
		// Only the master's copy has current access reports for a shared network.
		if n.Tombstone || n.ID == "" || n.Kind == "shared" && defaultHost != a.store.State.HostID {
			return
		}
		row, exists := netByID[n.ID]
		if !exists {
			hostID := n.HostID
			if hostID == "" {
				hostID = defaultHost
			}
			row = &vmPlacementNetwork{
				ID:           n.ID,
				Name:         n.Name,
				Kind:         n.Kind,
				HostID:       hostID,
				ReadyHostIDs: []string{},
			}
			netByID[n.ID] = row
		}
		if n.Kind != "shared" && (n.Status == "" || n.Status == "ready" || n.Status == "succeeded") {
			owner := n.HostID
			if owner == "" {
				owner = defaultHost
			}
			row.ReadyHostIDs = addReady(row.ReadyHostIDs, owner)
		}
		for _, ma := range n.MemberAccess {
			if ma.Error == "" && (ma.State == "" || ma.State == "ready") {
				row.ReadyHostIDs = addReady(row.ReadyHostIDs, ma.HostID)
			}
		}
	}
	for _, n := range masterNetworks {
		mergeNetwork(n, a.store.State.HostID)
	}

	mediaByID := map[string]*vmPlacementMedia{}
	mergeMedia := func(m protocol.Media, defaultHost string) {
		if m.ID == "" || m.Name == "" {
			return
		}
		row, exists := mediaByID[m.ID]
		if !exists {
			hostID := m.HostID
			if hostID == "" {
				hostID = defaultHost
			}
			row = &vmPlacementMedia{
				ID:           m.ID,
				Name:         m.Name,
				HostID:       hostID,
				StorageID:    m.StorageID,
				SizeBytes:    m.SizeBytes,
				ReadyHostIDs: []string{},
			}
			mediaByID[m.ID] = row
		}
		if m.Status == "" || m.Status == "ready" || m.Status == "succeeded" {
			owner := m.HostID
			if owner == "" {
				owner = defaultHost
			}
			row.ReadyHostIDs = addReady(row.ReadyHostIDs, owner)
		}
	}
	for _, m := range masterMedia {
		mergeMedia(m, a.store.State.HostID)
	}

	errs := map[string]string{}
	for _, hostID := range memberIDs {
		obs := memberObs[hostID]
		if !obs.fresh || obs.inv == nil {
			if obs.err != "" {
				errs[hostID] = obs.err
			} else {
				errs[hostID] = "member inventory unavailable"
			}
			continue
		}
		if obs.inv.Managed != nil {
			for _, st := range obs.inv.Managed.Storage {
				mergeStorage(st, hostID)
			}
			for _, n := range obs.inv.Managed.Networks {
				mergeNetwork(n, hostID)
			}
			for _, m := range obs.inv.Managed.Media {
				mergeMedia(m, hostID)
			}
		}
	}
	if len(errs) > 0 {
		out.Errors = errs
	}

	for _, row := range storageByID {
		sort.Strings(row.ReadyHostIDs)
		out.Storage = append(out.Storage, *row)
	}
	sort.Slice(out.Storage, func(i, j int) bool {
		if out.Storage[i].Name != out.Storage[j].Name {
			return out.Storage[i].Name < out.Storage[j].Name
		}
		return out.Storage[i].ID < out.Storage[j].ID
	})
	for _, row := range netByID {
		sort.Strings(row.ReadyHostIDs)
		out.Networks = append(out.Networks, *row)
	}
	sort.Slice(out.Networks, func(i, j int) bool {
		if out.Networks[i].Name != out.Networks[j].Name {
			return out.Networks[i].Name < out.Networks[j].Name
		}
		return out.Networks[i].ID < out.Networks[j].ID
	})
	for _, row := range mediaByID {
		sort.Strings(row.ReadyHostIDs)
		out.Media = append(out.Media, *row)
	}
	sort.Slice(out.Media, func(i, j int) bool {
		if out.Media[i].Name != out.Media[j].Name {
			return out.Media[i].Name < out.Media[j].Name
		}
		return out.Media[i].ID < out.Media[j].ID
	})
	return out
}

func (s *Service) clusterVMPlacement(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	reply(w, http.StatusOK, s.buildPlacement(r.Context(), a, membership))
}

func (s *Service) hostCommandKnown(ctx context.Context, a *runningAgent, hostID, requestID string) bool {
	if hostID == "" || hostID == a.store.State.HostID {
		return s.clusterCommandKnown(ctx, requestID)
	}
	_, status, err := agent.PeerGetHostCommand(ctx, a.store, hostID, requestID)
	return err == nil && status == http.StatusOK
}

func (s *Service) admitHostCommand(w http.ResponseWriter, r *http.Request, a *runningAgent, hostID string, cmd protocol.Command) (agent.ClusterOperation, bool, bool) {
	if hostID == "" || hostID == a.store.State.HostID {
		response, err := s.requestCluster(r.Context(), agent.ClusterCommandRequest{Command: &cmd})
		if err != nil {
			writeClusterError(w, err)
			return agent.ClusterOperation{}, false, false
		}
		return response.Operation, response.Replayed, true
	}
	extendDeadlines(w, 0, 45*time.Second)
	op, replayed, status, err := agent.PeerForwardHostCommand(r.Context(), a.store, hostID, cmd)
	if err != nil {
		if status < 400 || status >= 600 {
			status = http.StatusBadGateway
		}
		fail(w, status, err.Error())
		return agent.ClusterOperation{}, false, false
	}
	return op, replayed, true
}

func placementHostBlocker(a *runningAgent, membership protocol.ClusterMembership, hostID string) string {
	idx := slices.IndexFunc(membership.Members, func(m protocol.ClusterMember) bool {
		return m.HostID == hostID && m.Status != "ejected"
	})
	if idx < 0 {
		return "host is not a member of this cluster"
	}
	if agent.ClusterHostMaintenance(a.store, hostID) {
		return "host is in maintenance"
	}
	if membership.Members[idx].Status != "ready" {
		return "host is not ready (" + membership.Members[idx].Status + ")"
	}
	return ""
}

func placementWarnings(p vmPlacementView, spec protocol.VMCreateSpec) []string {
	var warnings []string
	storageReady := map[string]bool{}
	for _, st := range p.Storage {
		if slices.Contains(st.ReadyHostIDs, spec.HostID) {
			storageReady[st.ID] = true
		}
	}
	netReady := map[string]bool{}
	for _, n := range p.Networks {
		if slices.Contains(n.ReadyHostIDs, spec.HostID) {
			netReady[n.ID] = true
		}
	}
	mediaReady := map[string]bool{}
	for _, m := range p.Media {
		if slices.Contains(m.ReadyHostIDs, spec.HostID) {
			mediaReady[m.ID] = true
		}
	}
	seen := map[string]bool{}
	add := func(msg string) {
		if !seen[msg] {
			seen[msg] = true
			warnings = append(warnings, msg)
		}
	}
	for _, d := range spec.Disks {
		if d.StorageID != "" && !storageReady[d.StorageID] {
			add("storage " + d.StorageID + " is not reported ready on " + spec.HostID)
		}
	}
	for _, n := range spec.NICs {
		if n.NetworkID != "" && !netReady[n.NetworkID] {
			add("network " + n.NetworkID + " is not reported ready on " + spec.HostID)
		}
	}
	if spec.MediaID != "" && !mediaReady[spec.MediaID] {
		add("media " + spec.MediaID + " is not reported ready on " + spec.HostID)
	}
	if spec.DriversMediaID != "" && !mediaReady[spec.DriversMediaID] {
		add("driver disc " + spec.DriversMediaID + " is not reported ready on " + spec.HostID)
	}
	return warnings
}

func isLiveRunning(state string) bool {
	return state == "running" || state == "paused" || state == "in shutdown" || state == "starting"
}

func (s *Service) observeVMState(ctx context.Context, a *runningAgent, membership protocol.ClusterMembership, rec agent.ClusterVMRecordInfo) string {
	obs := s.observeHosts(ctx, a, membership, []string{rec.HostID})[rec.HostID]
	if obs.fresh && obs.inv != nil {
		for _, vm := range obs.inv.VMs {
			if vm.ID == rec.VMID && vm.State != "" {
				return vm.State
			}
		}
	}
	return "unknown"
}

func (s *Service) clusterVMCreate(w http.ResponseWriter, r *http.Request) {
	var v vmChangeRequest
	if !decodeLimit(w, r, 128<<10, &v) {
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	if !validRequestID(v.RequestID) || v.ID != "" || v.HostID == "" {
		fail(w, http.StatusBadRequest, "request_id and host_id are required and id must be empty")
		return
	}
	if slices.ContainsFunc(v.NICs, func(nic protocol.VMNIC) bool { return nic.ID != "" }) {
		fail(w, http.StatusBadRequest, "new VM interfaces cannot name an interface ID")
		return
	}
	if v.ClusterID == "" {
		v.ClusterID = membership.ClusterID
	} else if v.ClusterID != membership.ClusterID {
		fail(w, http.StatusBadRequest, "cluster_id must match this cluster")
		return
	}
	if len(v.Tags) > 0 {
		v.Tags = slices.Clone(v.Tags)
		slices.Sort(v.Tags)
		v.Tags = slices.Compact(v.Tags)
	}
	spec := v.VMCreateSpec
	spec.ID = derivedResourceID("vm/"+membership.ClusterID, v.RequestID)
	spec.ClusterID = membership.ClusterID
	spec.Revision = 0
	spec.Folder = "" // Core chooses the VM's folder
	if err := protocol.ValidateVMSpec(spec); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if spec.CPU.Count > 64 || spec.Memory.SizeMiB > 262144 {
		fail(w, http.StatusBadRequest, "vCPU count (max 64) or memory (max 262144 MiB) exceeds limit")
		return
	}
	if !s.hostCommandKnown(r.Context(), a, spec.HostID, v.RequestID) {
		if blocker := placementHostBlocker(a, membership, spec.HostID); blocker != "" {
			fail(w, http.StatusConflict, blocker)
			return
		}
		records, err := agent.ClusterVMRecords(a.store)
		if err != nil {
			fail(w, http.StatusServiceUnavailable, "cluster VM state unavailable")
			return
		}
		for _, rec := range records {
			if rec.VMID != spec.ID && strings.EqualFold(rec.Spec.Name, spec.Name) {
				fail(w, http.StatusConflict, "a VM named "+spec.Name+" already exists in this cluster")
				return
			}
		}
	}
	placement := s.buildPlacement(r.Context(), a, membership)
	warnings := placementWarnings(placement, spec)
	cmd := protocol.Command{
		OperationID:   v.RequestID,
		Kind:          "vm-create",
		VM:            &spec,
		NormalizeNICs: true,
	}
	op, replayed, ok := s.admitHostCommand(w, r, a, spec.HostID, cmd)
	if !ok {
		return
	}
	status := http.StatusAccepted
	if replayed {
		status = http.StatusOK
	}
	reply(w, status, vmChangeAnswer{
		OperationID: op.OperationID,
		Kind:        op.Kind,
		Status:      op.Status,
		Error:       op.Error,
		VMID:        spec.ID,
		HostID:      spec.HostID,
		Warnings:    warnings,
	})
}

func validateRawVMEditSpec(id string, cur protocol.VMCreateSpec, v vmChangeRequest) (protocol.VMCreateSpec, error) {
	if v.ID != "" && v.ID != id {
		return protocol.VMCreateSpec{}, fmt.Errorf("VM id in body does not match path")
	}
	if v.ClusterID != cur.ClusterID || v.HostID != cur.HostID {
		return protocol.VMCreateSpec{}, fmt.Errorf("editing does not move a VM to another cluster or host")
	}
	if v.StartAfterCreate {
		return protocol.VMCreateSpec{}, fmt.Errorf("start_after_create is only valid when creating a VM")
	}
	if len(v.Tags) > 0 {
		v.Tags = slices.Clone(v.Tags)
		slices.Sort(v.Tags)
		v.Tags = slices.Compact(v.Tags)
	}
	spec := v.VMCreateSpec
	spec.ID = id
	spec.Revision = cur.Revision + 1
	spec.Folder = cur.Folder // the VM keeps its folder
	if err := protocol.ValidateVMSpec(spec); err != nil {
		return protocol.VMCreateSpec{}, err
	}
	if spec.CPU.Count > 64 || spec.Memory.SizeMiB > 262144 {
		return protocol.VMCreateSpec{}, fmt.Errorf("vCPU count (max 64) or memory (max 262144 MiB) exceeds limit")
	}
	return spec, nil
}

func settleVMEditSpec(cur, spec protocol.VMCreateSpec) (protocol.VMCreateSpec, []string, error) {
	settled := spec
	protocol.KeepUnsentSettings(&cur, &settled)
	if err := protocol.ValidateVMSpec(settled); err != nil {
		return protocol.VMCreateSpec{}, nil, err
	}
	changes, err := protocol.NeedsStop(cur, settled)
	if err != nil {
		return protocol.VMCreateSpec{}, nil, err
	}
	stops := make([]string, 0, len(changes))
	for _, ch := range changes {
		stops = append(stops, string(ch))
	}
	return settled, stops, nil
}

func validateVMEditSpec(id string, cur protocol.VMCreateSpec, v vmChangeRequest) (protocol.VMCreateSpec, protocol.VMCreateSpec, []string, error) {
	spec, err := validateRawVMEditSpec(id, cur, v)
	if err != nil {
		return protocol.VMCreateSpec{}, protocol.VMCreateSpec{}, nil, err
	}
	settled, stops, err := settleVMEditSpec(cur, spec)
	if err != nil {
		return protocol.VMCreateSpec{}, protocol.VMCreateSpec{}, nil, err
	}
	return spec, settled, stops, nil
}

func pendingMigrationBlocks(m *protocol.ClusterVMMigration) bool {
	return m != nil && (m.Stage != "abort-target" || len(m.Copies) > 0 && !m.SourceUndone)
}

func (s *Service) clusterVMEditCheck(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validRequestID(id) {
		fail(w, http.StatusBadRequest, "invalid VM id")
		return
	}
	var v vmChangeRequest
	if !decodeLimit(w, r, 128<<10, &v) {
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	rec, found, err := agent.ClusterVMRecordByID(a.store, id)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "cluster VM state unavailable")
		return
	}
	if !found {
		fail(w, http.StatusNotFound, "VM not found")
		return
	}
	_, _, stops, err := validateVMEditSpec(id, rec.Spec, v)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	liveState := s.observeVMState(r.Context(), a, membership, rec)
	running := isLiveRunning(liveState)
	refusal := ""
	switch {
	case pendingMigrationBlocks(rec.PendingMigration):
		refusal = "the VM is moving to another host; edits wait until the move ends"
	case rec.PendingCrossSite:
		refusal = "the VM is in a cross-site migration; edits wait until it ends"
	case running && len(stops) > 0:
		refusal = "stop the VM before changing " + strings.Join(stops, ", ")
	}
	reply(w, http.StatusOK, vmEditCheckAnswer{
		State:     liveState,
		Running:   running,
		NeedsStop: stops,
		Refusal:   refusal,
	})
}

func (s *Service) clusterVMUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var v vmChangeRequest
	if !decodeLimit(w, r, 128<<10, &v) {
		return
	}
	if !validRequestID(id) || !validRequestID(v.RequestID) {
		fail(w, http.StatusBadRequest, "request_id and VM id are required")
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	rec, found, err := agent.ClusterVMRecordByID(a.store, id)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "cluster VM state unavailable")
		return
	}
	if !found {
		fail(w, http.StatusNotFound, "VM not found")
		return
	}
	spec, err := validateRawVMEditSpec(id, rec.Spec, v)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	known := s.hostCommandKnown(r.Context(), a, rec.HostID, v.RequestID)
	// A retry must match the host's original request, even if a later edit changed the CPU.
	settled := spec
	if !known {
		var stops []string
		settled, stops, err = settleVMEditSpec(rec.Spec, spec)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		if blocker := placementHostBlocker(a, membership, rec.HostID); blocker != "" {
			fail(w, http.StatusConflict, blocker)
			return
		}
		if pendingMigrationBlocks(rec.PendingMigration) {
			fail(w, http.StatusConflict, "the VM is moving to another host; edits wait until the move ends")
			return
		}
		if rec.PendingCrossSite {
			fail(w, http.StatusConflict, "the VM is in a cross-site migration; edits wait until it ends")
			return
		}
		if !strings.EqualFold(spec.Name, rec.Spec.Name) {
			records, rerr := agent.ClusterVMRecords(a.store)
			if rerr != nil {
				fail(w, http.StatusServiceUnavailable, "cluster VM state unavailable")
				return
			}
			for _, other := range records {
				if other.VMID != id && strings.EqualFold(other.Spec.Name, spec.Name) {
					fail(w, http.StatusConflict, "a VM named "+spec.Name+" already exists in this cluster")
					return
				}
			}
		}
		liveState := s.observeVMState(r.Context(), a, membership, rec)
		if isLiveRunning(liveState) && len(stops) > 0 {
			fail(w, http.StatusConflict, "stop the VM before changing "+strings.Join(stops, ", "))
			return
		}
	}
	normalizeNICs := !protocol.USBOnlyUpdate(rec.Spec, settled) &&
		(!protocol.VMNICClaimsEqual(rec.Spec, spec) ||
			slices.ContainsFunc(rec.Spec.NICs, func(nic protocol.VMNIC) bool { return nic.ID == "" }))
	cmd := protocol.Command{
		OperationID:   v.RequestID,
		Kind:          "vm-update",
		VM:            &spec,
		NormalizeNICs: normalizeNICs,
	}
	op, replayed, ok := s.admitHostCommand(w, r, a, rec.HostID, cmd)
	if !ok {
		return
	}
	status := http.StatusAccepted
	if replayed {
		status = http.StatusOK
	}
	reply(w, status, vmChangeAnswer{
		OperationID: op.OperationID,
		Kind:        op.Kind,
		Status:      op.Status,
		Error:       op.Error,
		VMID:        id,
		HostID:      rec.HostID,
	})
}

func (s *Service) clusterVMDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		RequestID     string `json:"request_id"`
		DeleteDisks   bool   `json:"delete_disks"`
		SnapshotCount int    `json:"snapshot_count"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !validRequestID(id) || !validRequestID(body.RequestID) || body.SnapshotCount < 0 || body.SnapshotCount > 32 {
		fail(w, http.StatusBadRequest, "request_id, VM id and valid snapshot_count (0-32) are required")
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	rec, found, err := agent.ClusterVMRecordByID(a.store, id)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "cluster VM state unavailable")
		return
	}
	if !found {
		op, oldCmd, jfound, jerr := agent.GetJournalCommand(r.Context(), a.store, body.RequestID)
		if jerr != nil {
			fail(w, http.StatusServiceUnavailable, "this host cannot record the change right now; try again once Nex Core is running")
			return
		}
		if jfound {
			if oldCmd == nil || oldCmd.Kind != "vm-delete" || oldCmd.Delete == nil ||
				oldCmd.Delete.VMID != id || oldCmd.Delete.DeleteDisks != body.DeleteDisks ||
				oldCmd.Delete.SnapshotCount != body.SnapshotCount {
				fail(w, http.StatusConflict, agent.ErrClusterCommandConflict.Error())
				return
			}
			reply(w, http.StatusOK, agent.ClusterOperation{
				OperationID: op.OperationID,
				Kind:        op.Kind,
				Status:      op.Status,
				Error:       op.Error,
			})
			return
		}
		var remoteMembers []protocol.ClusterMember
		unreachable := false
		for _, m := range membership.Members {
			if m.HostID == a.store.State.HostID || m.Status == "ejected" {
				continue
			}
			if m.PeerOrigin == "" {
				unreachable = true
				continue
			}
			remoteMembers = append(remoteMembers, m)
		}
		var matched *agent.ClusterOperation
		if len(remoteMembers) > 0 {
			type replayProbe struct {
				op     agent.ClusterOperation
				status int
				err    error
			}
			probes := make([]replayProbe, len(remoteMembers))
			var wg sync.WaitGroup
			for i, m := range remoteMembers {
				wg.Add(1)
				go func(idx int, member protocol.ClusterMember) {
					defer wg.Done()
					pCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
					defer cancel()
					wantDelete := protocol.Command{
						OperationID: body.RequestID,
						Kind:        "vm-delete",
						Delete: &protocol.VMDeleteRequest{
							VMID:          id,
							ClusterID:     membership.ClusterID,
							HostID:        member.HostID,
							DeleteDisks:   body.DeleteDisks,
							SnapshotCount: body.SnapshotCount,
						},
					}
					op, status, perr := agent.PeerVerifyHostCommandReplay(pCtx, a.store, member.HostID, wantDelete)
					probes[idx] = replayProbe{op: op, status: status, err: perr}
				}(i, m)
			}
			wg.Wait()
			for _, p := range probes {
				if p.status == http.StatusConflict {
					fail(w, http.StatusConflict, agent.ErrClusterCommandConflict.Error())
					return
				}
				if p.err == nil && p.status == http.StatusOK && matched == nil {
					cp := p.op
					matched = &cp
				} else if p.status != http.StatusNotFound && p.status != http.StatusOK {
					unreachable = true
				}
			}
		}
		if matched != nil {
			reply(w, http.StatusOK, *matched)
			return
		}
		if unreachable {
			fail(w, http.StatusServiceUnavailable, "VM not found on master and one or more cluster members could not be checked for a replay receipt; retry when members are reachable")
			return
		}
		fail(w, http.StatusNotFound, "VM not found")
		return
	}
	if !s.hostCommandKnown(r.Context(), a, rec.HostID, body.RequestID) {
		if pendingMigrationBlocks(rec.PendingMigration) {
			fail(w, http.StatusConflict, "the VM is moving to another host; wait until the move ends")
			return
		}
		if rec.PendingCrossSite {
			fail(w, http.StatusConflict, "the VM is in a cross-site migration; wait until it ends")
			return
		}
		liveState := s.observeVMState(r.Context(), a, membership, rec)
		if isLiveRunning(liveState) {
			fail(w, http.StatusConflict, "stop the VM before deleting it")
			return
		}
	}
	s.queueHostCommand(w, r, rec.HostID, protocol.Command{
		OperationID: body.RequestID,
		Kind:        "vm-delete",
		Delete: &protocol.VMDeleteRequest{
			VMID:          id,
			ClusterID:     membership.ClusterID,
			HostID:        rec.HostID,
			DeleteDisks:   body.DeleteDisks,
			SnapshotCount: body.SnapshotCount,
		},
	})
}

func (s *Service) clusterVMMedia(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		RequestID string `json:"request_id"`
		Action    string `json:"action"`
		MediaID   string `json:"media_id,omitempty"`
		Drive     string `json:"drive,omitempty"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !validRequestID(id) || !validRequestID(body.RequestID) ||
		!protocol.ValidMediaAction(body.Action) || !protocol.ValidMediaDrive(body.Drive) ||
		(body.Action == "insert" && body.MediaID == "") ||
		(body.Action == "eject" && body.MediaID != "") {
		fail(w, http.StatusBadRequest, "request_id, VM id, action (insert or eject) and matching media_id are required")
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	rec, found, err := agent.ClusterVMRecordByID(a.store, id)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "cluster VM state unavailable")
		return
	}
	if !found {
		fail(w, http.StatusNotFound, "VM not found")
		return
	}
	if body.Action == "insert" && !s.hostCommandKnown(r.Context(), a, rec.HostID, body.RequestID) {
		drivers := body.Drive == "drivers"
		other := rec.Spec.DriversMediaID
		if drivers {
			other = rec.Spec.MediaID
		}
		if other == body.MediaID {
			fail(w, http.StatusBadRequest, "the driver disc must differ from the install media")
			return
		}
		placement := s.buildPlacement(r.Context(), a, membership)
		mediaReady := slices.ContainsFunc(placement.Media, func(m vmPlacementMedia) bool {
			return m.ID == body.MediaID && slices.Contains(m.ReadyHostIDs, rec.HostID)
		})
		if !mediaReady {
			label := "the install ISO"
			if drivers {
				label = "the driver disc ISO"
			}
			fail(w, http.StatusNotFound, label+" is not registered and verified on the VM's host and cluster")
			return
		}
	}
	s.queueHostCommand(w, r, rec.HostID, protocol.Command{
		OperationID: body.RequestID,
		Kind:        "vm-media",
		VMMedia: &protocol.VMMediaRequest{
			VMID:      id,
			ClusterID: membership.ClusterID,
			HostID:    rec.HostID,
			Action:    body.Action,
			Drive:     body.Drive,
			MediaID:   body.MediaID,
		},
	})
}

func (s *Service) clusterVMClone(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		OperationID string   `json:"operation_id"`
		NewVMID     string   `json:"new_vm_id"`
		NewVMName   string   `json:"new_vm_name"`
		StorageID   string   `json:"storage_id"`
		NetworkIDs  []string `json:"network_ids,omitempty"`
		HostID      string   `json:"host_id,omitempty"`
	}
	if !decode(w, r, &body) {
		return
	}
	clone := protocol.SnapshotCloneRequest{
		NewVMID:     body.NewVMID,
		NewVMName:   strings.TrimSpace(body.NewVMName),
		StorageID:   body.StorageID,
		NetworkIDs:  body.NetworkIDs,
		HostID:      body.HostID,
		FromCurrent: true,
	}
	pointID := "clone-" + body.NewVMID
	if !validRequestID(id) || !protocol.ValidSnapshotOperationID(body.OperationID) ||
		body.OperationID == pointID || clone.Valid() != nil || clone.NewVMID == id {
		fail(w, http.StatusBadRequest, "invalid VM, operation, new VM or storage")
		return
	}
	request := protocol.Command{
		OperationID: body.OperationID,
		Kind:        "snapshot-clone",
		Snapshot:    &protocol.VMSnapshotRequest{SnapshotID: pointID, Clone: &clone},
	}
	s.submitSnapshotCommand(w, r, id, request, "clone operation result unavailable")
}

func (s *Service) vmBackupCapacity(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	if !protocol.ValidSnapshotOperationID(id) || r.URL.RawQuery != "" {
		fail(w, http.StatusBadRequest, "invalid backup capacity query")
		return
	}
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	ownerHostID := a.store.State.HostID
	if membership, err := agent.Membership(a.store); err == nil && membership.MasterHostID == a.store.State.HostID {
		owner, found, err := agent.ClusterVMOwnerHost(a.store, id)
		if err != nil {
			fail(w, http.StatusServiceUnavailable, "cluster VM state unavailable")
			return
		}
		if !found {
			fail(w, http.StatusNotFound, "VM not found")
			return
		}
		if owner != "" {
			ownerHostID = owner
		}
	}
	if ownerHostID != a.store.State.HostID {
		req := r.Clone(r.Context())
		u := *r.URL
		u.RawQuery = "vm_id=" + url.QueryEscape(id)
		req.URL = &u
		s.forwardPeerObservation(w, req, a, ownerHostID, "backup-capacity")
		return
	}
	req := r.Clone(r.Context())
	u := *r.URL
	u.Path = "/backup-capacity"
	u.RawQuery = "vm_id=" + url.QueryEscape(id)
	req.URL = &u
	agent.StatsHandler(s.cfg.AgentStateDir, a.store).ServeHTTP(w, req)
}
