// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/version"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("GET /api/local/v1/cluster/members", s.auth(s.clusterMembersReport))
		m.HandleFunc("PUT /api/local/v1/cluster/name", s.auth(s.clusterRename))
		m.HandleFunc("POST /api/local/v1/cluster/master/cancel", s.auth(s.clusterMasterCancel))
		m.HandleFunc("POST /api/local/v1/cluster/members/{host_id}/maintenance", s.auth(s.clusterMemberMaintenance))
		m.HandleFunc("POST /api/local/v1/cluster/members/{host_id}/power", s.auth(s.clusterMemberPower))
		m.HandleFunc("POST /api/local/v1/cluster/members/{host_id}/evacuation", s.auth(s.clusterMemberEvacuation))
		m.HandleFunc("POST /api/local/v1/cluster/members/{host_id}/evacuation/preview", s.auth(s.clusterMemberEvacuationPreview))
		m.HandleFunc("GET /api/local/v1/cluster/evacuations", s.auth(s.clusterEvacuations))
		m.HandleFunc("GET /api/local/v1/cluster/stats", s.auth(s.clusterStats))
	})
}

// strictClusterRequestID matches Core's validRequestID: 1-64 ASCII letters, digits, _ or -,
// starting with a letter or digit.
var strictClusterRequestID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

const clusterCancelFenceRequired = "to power off the host that was taking over, send fence_confirmed with fence_host_ids naming that host once, or send neither"

// requireClusterMaster verifies this host is enrolled and is the cluster master; on a member it
// responds 409 naming the master (with master_host_id, master_hostname and master_address).
func (s *Service) requireClusterMaster(w http.ResponseWriter) (*runningAgent, protocol.ClusterMembership, bool) {
	a := s.clusterAgent(w)
	if a == nil {
		return nil, protocol.ClusterMembership{}, false
	}
	membership, err := agent.Membership(a.store)
	if err != nil {
		fail(w, http.StatusConflict, "cluster membership is unavailable")
		return nil, protocol.ClusterMembership{}, false
	}
	if membership.MasterHostID != a.store.State.HostID {
		writeNotMasterConflict(w, membership)
		return nil, protocol.ClusterMembership{}, false
	}
	return a, membership, true
}

func writeNotMasterConflict(w http.ResponseWriter, membership protocol.ClusterMembership) {
	masterID := membership.MasterHostID
	body := map[string]string{"master_host_id": masterID}
	name := masterID
	if name == "" {
		name = "the cluster master"
	}
	for _, m := range membership.Members {
		if m.HostID != masterID {
			continue
		}
		if m.Hostname != "" {
			body["master_hostname"] = m.Hostname
			name = fmt.Sprintf("%s (%s)", m.Hostname, masterID)
		}
		if addr := peerOriginHost(m.PeerOrigin); addr != "" {
			body["master_address"] = addr
			name = fmt.Sprintf("%s at %s", name, addr)
		}
		break
	}
	body["error"] = "this host is not the cluster master; connect to " + name
	reply(w, http.StatusConflict, body)
}

func peerOriginHost(origin string) string {
	if origin == "" {
		return ""
	}
	u, err := url.Parse(origin)
	if err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	rest := strings.TrimPrefix(origin, "https://")
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

func nonEjectedMember(membership protocol.ClusterMembership, hostID string) (protocol.ClusterMember, bool) {
	for _, m := range membership.Members {
		if m.HostID == hostID && m.Status != "ejected" {
			return m, true
		}
	}
	return protocol.ClusterMember{}, false
}

func formatRFC3339OrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// clusterRename implements PUT /api/local/v1/cluster/name.
func (s *Service) clusterRename(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID    string `json:"request_id"`
		Name         string `json:"name"`
		ExpectedName string `json:"expected_name"`
	}
	if !decode(w, r, &v) {
		return
	}
	if !strictClusterRequestID.MatchString(v.RequestID) || !protocol.ValidResourceName(v.Name) || !protocol.ValidResourceName(v.ExpectedName) {
		fail(w, http.StatusBadRequest, "a stable request_id, name and expected_name are required")
		return
	}
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	if !s.clusterCommandKnown(r.Context(), v.RequestID) {
		if current := agent.ClusterName(a.store); current != v.ExpectedName {
			fail(w, http.StatusConflict, "cluster name changed; refresh the cluster and try again")
			return
		}
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: v.RequestID,
		Kind:        "cluster-rename",
		ClusterRename: &protocol.ClusterRenameRequest{
			ClusterID:    membership.ClusterID,
			Name:         v.Name,
			ExpectedName: v.ExpectedName,
		},
	})
}

// clusterMasterCancel implements POST /api/local/v1/cluster/master/cancel.
func (s *Service) clusterMasterCancel(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID       string   `json:"request_id"`
		HostID          string   `json:"host_id"`
		ExpectedVersion uint64   `json:"expected_version"`
		FenceConfirmed  bool     `json:"fence_confirmed"`
		FenceHostIDs    []string `json:"fence_host_ids"`
	}
	if !decode(w, r, &v) {
		return
	}
	if !strictClusterRequestID.MatchString(v.RequestID) || v.HostID == "" || len(v.HostID) > 128 {
		fail(w, http.StatusBadRequest, "a stable request_id and the transfer target host_id are required")
		return
	}
	if v.FenceConfirmed != (len(v.FenceHostIDs) != 0) {
		fail(w, http.StatusBadRequest, clusterCancelFenceRequired)
		return
	}
	var fence []string
	if v.FenceConfirmed {
		fence = slices.Clone(v.FenceHostIDs)
		slices.Sort(fence)
		for i, h := range fence {
			if h == "" || len(h) > 128 || (i > 0 && fence[i-1] == h) {
				fail(w, http.StatusBadRequest, clusterCancelFenceRequired)
				return
			}
		}
	}
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	if !s.clusterCommandKnown(r.Context(), v.RequestID) {
		for _, h := range fence {
			if _, exists := nonEjectedMember(membership, h); !exists {
				fail(w, http.StatusBadRequest, fmt.Sprintf("host %s is not a host of this cluster; confirm only the hosts this cluster reports", h))
				return
			}
		}
		if v.ExpectedVersion != 0 && v.ExpectedVersion != membership.Generation {
			fail(w, http.StatusConflict, "the cluster's members changed since you loaded this page; reload and try again")
			return
		}
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: v.RequestID,
		Kind:        "cluster-transfer",
		Cluster: &protocol.ClusterCommand{
			RequestID:       v.RequestID,
			Action:          "transfer-cancel",
			Membership:      protocol.ClusterMembership{MasterHostID: a.store.State.HostID},
			MemberHostID:    v.HostID,
			ExpectedVersion: v.ExpectedVersion,
			FenceConfirmed:  v.FenceConfirmed,
			FenceHostIDs:    fence,
		},
	})
}

// clusterMemberMaintenance implements POST /api/local/v1/cluster/members/{host_id}/maintenance.
func (s *Service) clusterMemberMaintenance(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID       string `json:"request_id"`
		Enabled         bool   `json:"enabled"`
		ExpectedVersion uint64 `json:"expected_version"`
	}
	if !decode(w, r, &v) {
		return
	}
	hostID := r.PathValue("host_id")
	if !strictClusterRequestID.MatchString(v.RequestID) || hostID == "" || len(hostID) > 128 {
		fail(w, http.StatusBadRequest, "a stable request_id and the member host are required")
		return
	}
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	if !s.clusterCommandKnown(r.Context(), v.RequestID) {
		if _, exists := nonEjectedMember(membership, hostID); !exists {
			fail(w, http.StatusConflict, "this host is not a member of the selected cluster")
			return
		}
		if v.ExpectedVersion != 0 && v.ExpectedVersion != membership.Generation {
			fail(w, http.StatusConflict, "the cluster's members changed since you loaded this page; reload and try again")
			return
		}
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: v.RequestID,
		Kind:        "cluster-maintenance",
		Cluster: &protocol.ClusterCommand{
			RequestID:       v.RequestID,
			Action:          "maintenance",
			Membership:      protocol.ClusterMembership{MasterHostID: a.store.State.HostID},
			MemberHostID:    hostID,
			Enabled:         v.Enabled,
			ExpectedVersion: v.ExpectedVersion,
		},
	})
}

// clusterMemberPower implements POST /api/local/v1/cluster/members/{host_id}/power.
func (s *Service) clusterMemberPower(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID string `json:"request_id"`
		protocol.HostPowerRequest
	}
	if !decode(w, r, &v) {
		return
	}
	hostID := r.PathValue("host_id")
	if !nexupdate.ValidRequestID(v.RequestID) || hostID == "" || len(hostID) > 128 || v.HostPowerRequest.Valid(hostID) != nil {
		fail(w, http.StatusBadRequest, "a stable request_id, valid action and confirmed_host_id matching the route are required")
		return
	}
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	known := s.clusterCommandKnown(r.Context(), v.RequestID)
	if !known {
		member, exists := nonEjectedMember(membership, hostID)
		if !exists || member.Status != "ready" {
			fail(w, http.StatusConflict, "the target is not a ready member of the selected cluster")
			return
		}
	}
	expiresAt := agent.HostPowerExpiryFor(r.Context(), a.store, v.RequestID)
	if expiresAt.IsZero() {
		expiresAt = time.Now().UTC().Add(protocol.HostPowerAdmissionWindow).Truncate(time.Minute)
	}
	req := v.HostPowerRequest
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: v.RequestID,
		Kind:        "cluster-host-power",
		Cluster: &protocol.ClusterCommand{
			RequestID:      v.RequestID,
			Action:         "host-power",
			MemberHostID:   hostID,
			Power:          &req,
			Membership:     protocol.ClusterMembership{MasterHostID: a.store.State.HostID},
			PowerExpiresAt: expiresAt,
		},
	})
}

// clusterMemberEvacuation implements POST /api/local/v1/cluster/members/{host_id}/evacuation.
func (s *Service) clusterMemberEvacuation(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID       string `json:"request_id"`
		Action          string `json:"action"`
		ExitMaintenance bool   `json:"exit_maintenance"`
	}
	if !decode(w, r, &v) {
		return
	}
	hostID := r.PathValue("host_id")
	req := protocol.ClusterEvacuationRequest{Action: v.Action, ExitMaintenance: v.ExitMaintenance}
	if !strictClusterRequestID.MatchString(v.RequestID) || hostID == "" || len(hostID) > 128 || req.Valid() != nil {
		fail(w, http.StatusBadRequest, "a stable request_id and an action of evacuate, return or cancel are required")
		return
	}
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	if !s.clusterCommandKnown(r.Context(), v.RequestID) {
		if _, exists := nonEjectedMember(membership, hostID); !exists {
			fail(w, http.StatusConflict, "this host is not a member of the selected cluster")
			return
		}
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: v.RequestID,
		Kind:        "cluster-evacuate",
		Cluster: &protocol.ClusterCommand{
			RequestID:    v.RequestID,
			Action:       "evacuate",
			Membership:   protocol.ClusterMembership{MasterHostID: a.store.State.HostID},
			MemberHostID: hostID,
			Evacuation:   &req,
		},
	})
}

// clusterMemberEvacuationPreview implements POST /api/local/v1/cluster/members/{host_id}/evacuation/preview.
func (s *Service) clusterMemberEvacuationPreview(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 || r.Header.Get("Content-Type") != "" {
		if !decode(w, r, &struct{}{}) {
			return
		}
	}
	hostID := r.PathValue("host_id")
	if hostID == "" || len(hostID) > 128 {
		fail(w, http.StatusBadRequest, "host_id is required")
		return
	}
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	result := agent.ExecuteClusterEvacuationPreview(ctx, a.store, protocol.ClusterRequest{
		RequestID:    randomID(),
		ClusterID:    membership.ClusterID,
		HostID:       a.store.State.HostID,
		Action:       protocol.ClusterEvacuationPreviewAction,
		MemberHostID: hostID,
	})
	if result.Status != "succeeded" || result.Evacuation == nil {
		msg := result.Error
		if msg == "" {
			msg = "the cluster master could not plan this evacuation"
		}
		fail(w, http.StatusConflict, msg)
		return
	}
	reply(w, http.StatusOK, result.Evacuation)
}

// clusterEvacuations implements GET /api/local/v1/cluster/evacuations.
func (s *Service) clusterEvacuations(w http.ResponseWriter, r *http.Request) {
	a, _, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	evacuations := agent.ClusterEvacuationsForCluster(a.store)
	if evacuations == nil {
		evacuations = []protocol.ClusterEvacuation{}
	}
	reply(w, http.StatusOK, map[string]any{"evacuations": evacuations})
}

// Members report (GET /api/local/v1/cluster/members)

var localClusterConvergeChecks = []string{
	"cluster-storage-reconciliation",
	"cluster-network-reconciliation",
	"cluster-authority-replica",
	"cluster-restricted",
	"cluster-promotion",
	"cluster-authority-transfer",
	"cluster-vm-cpu",
}

type memberConvergeCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type memberAccessCounts struct {
	Healthy int `json:"healthy"`
	Pending int `json:"pending"`
	Failed  int `json:"failed"`
	Stale   int `json:"stale"`
}

type memberAccessFailure struct {
	Kind  string `json:"kind"`
	ID    string `json:"id"`
	Name  string `json:"name"`
	Error string `json:"error"`
}

type memberReplicaView struct {
	Generation             uint64 `json:"generation"`
	Digest                 string `json:"digest"`
	Verified               bool   `json:"verified"`
	ReceivedAt             string `json:"received_at"`
	AcknowledgedGeneration uint64 `json:"acknowledged_generation"`
	AcknowledgedAt         string `json:"acknowledged_at"`
	Error                  string `json:"error"`
	State                  string `json:"state"`
}

type memberGuestsView struct {
	Known   bool     `json:"known"`
	Total   int      `json:"total"`
	Running int      `json:"running"`
	Names   []string `json:"names"`
}

type memberLastOperation struct {
	OperationID string `json:"operation_id"`
	Kind        string `json:"kind"`
	Action      string `json:"action"`
	Status      string `json:"status"`
	Error       string `json:"error"`
	RequestedAt string `json:"requested_at"`
}

type memberPromotionReport struct {
	HostID string `json:"host_id"`
	Stage  string `json:"stage"`
	Status string `json:"status"`
	Error  string `json:"error"`
}

type memberReportRow struct {
	HostID           string                            `json:"host_id"`
	Name             string                            `json:"name"`
	Role             string                            `json:"role"`
	Status           string                            `json:"status"`
	Error            string                            `json:"error"`
	PeerOrigin       string                            `json:"peer_origin"`
	JoinedAt         string                            `json:"joined_at"`
	Connection       string                            `json:"connection"`
	CoreVersion      string                            `json:"core_version"`
	ObservedAt       string                            `json:"observed_at"`
	Checks           []memberConvergeCheck             `json:"checks"`
	Access           memberAccessCounts                `json:"access"`
	Failures         []memberAccessFailure             `json:"failures"`
	Join             *protocol.ClusterJoinStatus       `json:"join"`
	Replica          *memberReplicaView                `json:"replica"`
	Maintenance      bool                              `json:"maintenance"`
	MaintenanceSince string                            `json:"maintenance_since"`
	Power            *protocol.HostPower               `json:"power"`
	Guests           memberGuestsView                  `json:"guests"`
	LastMaintenance  *memberLastOperation              `json:"last_maintenance"`
	Evacuation       *protocol.ClusterEvacuation       `json:"evacuation"`
	LastEvacuation   *memberLastOperation              `json:"last_evacuation"`
	Transfer         *protocol.ClusterTransferStatus   `json:"transfer"`
	Watchdog         *protocol.ClusterHostWatchdog     `json:"watchdog"`
	Restricted       *protocol.ClusterRestrictedStatus `json:"restricted"`
}

type membersReportResponse struct {
	ClusterID      string                           `json:"cluster_id"`
	ClusterName    string                           `json:"cluster_name"`
	MasterHostID   string                           `json:"master_host_id"`
	Generation     uint64                           `json:"generation"`
	Authority      *protocol.ClusterAuthorityRecord `json:"authority"`
	Transfer       *protocol.ClusterTransferStatus  `json:"transfer"`
	LastTransfer   *memberLastOperation             `json:"last_transfer"`
	LastPromotion  *memberLastOperation             `json:"last_promotion"`
	MasterConflict []string                         `json:"master_conflict"`
	Promotion      *memberPromotionReport           `json:"promotion"`
	Members        []memberReportRow                `json:"members"`
	ObservedAt     string                           `json:"observed_at"`
}

func (s *Service) clusterMembersReport(w http.ResponseWriter, r *http.Request) {
	a, rawMembership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	now := time.Now().UTC()
	selfID := a.store.State.HostID
	membership := rawMembership
	if overlay := agent.ClusterReplicaMembership(a.store, &rawMembership); overlay != nil {
		membership = *overlay
	}
	authority := agent.ClusterAuthorityReport(a.store)
	evacByHost := map[string]protocol.ClusterEvacuation{}
	for _, ev := range agent.ClusterEvacuationsForCluster(a.store) {
		evacByHost[ev.HostID] = ev
	}

	// Collect latest operations from master journal.
	lastMaint := map[string]*memberLastOperation{}
	lastEvac := map[string]*memberLastOperation{}
	var lastTransfer, lastPromotion *memberLastOperation
	if ops, err := agent.ListJournalDetails(r.Context(), a.store); err == nil {
		for _, op := range ops {
			reqAt := ""
			if op.RequestedAt != nil {
				reqAt = op.RequestedAt.UTC().Format(time.RFC3339)
			}
			item := memberLastOperation{
				OperationID: op.OperationID,
				Kind:        op.Kind,
				Action:      op.Action,
				Status:      op.Status,
				Error:       op.Error,
				RequestedAt: reqAt,
			}
			switch op.Kind {
			case "cluster-maintenance":
				if op.Target != "" && lastMaint[op.Target] == nil {
					cp := item
					lastMaint[op.Target] = &cp
				}
			case "cluster-evacuate":
				if op.Target != "" && lastEvac[op.Target] == nil {
					cp := item
					lastEvac[op.Target] = &cp
				}
			case "cluster-transfer":
				if lastTransfer == nil {
					cp := item
					lastTransfer = &cp
				}
			case "cluster-promote":
				if lastPromotion == nil {
					cp := item
					lastPromotion = &cp
				}
			}
		}
	}

	// Load master's shared storage/network access tables once.
	managedEngine := vmhost.NewManaged(filepath.Join(s.cfg.AgentStateDir, vmhost.JournalDir))
	appliedStorage, _ := managedEngine.AppliedStorage()
	storageWithAccess := agent.ClusterStorageMemberAccess(a.store, appliedStorage)
	appliedNetworks, _ := managedEngine.AppliedNetworks()
	networksWithAccess := agent.ClusterNetworkMemberAccess(a.store, appliedNetworks)

	// Fetch member inventories concurrently with bounded timeout.
	type memberInvResult struct {
		inv *protocol.Inventory
		ok  bool
	}
	invResults := map[string]memberInvResult{}
	var invMu sync.Mutex
	var wg sync.WaitGroup
	for _, m := range membership.Members {
		if m.Status == "ejected" {
			continue
		}
		if m.HostID == selfID {
			inv := agent.LastInventory(s.cfg.AgentStateDir)
			if inv == nil {
				inv = s.fallbackLocalInventory(r.Context(), a.store)
			}
			invMu.Lock()
			invResults[m.HostID] = memberInvResult{inv: inv, ok: true}
			invMu.Unlock()
			continue
		}
		member := m
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			status, _, body, err := agent.PeerHostObservation(ctx, a.store, member.HostID, "inventory", "")
			if err != nil || status != http.StatusOK {
				return
			}
			var inv protocol.Inventory
			if json.Unmarshal(body, &inv) != nil {
				return
			}
			invMu.Lock()
			invResults[member.HostID] = memberInvResult{inv: &inv, ok: true}
			invMu.Unlock()
		}()
	}
	wg.Wait()

	authorityGen := uint64(0)
	if authority != nil {
		authorityGen = authority.Generation
	}
	replicaPeak := uint64(0)
	for _, m := range membership.Members {
		if m.Status != "ejected" && m.HostID != selfID && invResults[m.HostID].ok && m.ReplicaGeneration > replicaPeak {
			replicaPeak = m.ReplicaGeneration
		}
	}

	rows := make([]memberReportRow, 0, len(membership.Members))
	masterConflict := []string{}
	var promotionReport *memberPromotionReport
	const staleAfter = 3 * time.Minute

	for _, m := range membership.Members {
		if m.Status == "ejected" {
			continue
		}
		isMaster := m.HostID == selfID
		name := m.Hostname
		if name == "" {
			name = m.HostID
		}
		role := "member"
		if isMaster {
			role = "master"
		}
		res := invResults[m.HostID]
		row := memberReportRow{
			HostID:           m.HostID,
			Name:             name,
			Role:             role,
			Status:           m.Status,
			Error:            m.Error,
			PeerOrigin:       m.PeerOrigin,
			JoinedAt:         formatRFC3339OrEmpty(m.ObservedAt),
			Connection:       "unreachable",
			Checks:           []memberConvergeCheck{},
			Failures:         []memberAccessFailure{},
			Maintenance:      m.Maintenance,
			MaintenanceSince: formatRFC3339OrEmpty(m.MaintenanceSince),
			Power:            m.Power,
			Guests:           memberGuestsView{Names: []string{}},
			LastMaintenance:  lastMaint[m.HostID],
			LastEvacuation:   lastEvac[m.HostID],
			Watchdog:         m.Watchdog,
		}
		if ev, ok := evacByHost[m.HostID]; ok {
			cp := ev
			row.Evacuation = &cp
		}

		if res.ok && res.inv != nil {
			inv := res.inv
			row.Connection = "fresh"
			if inv.Hostname != "" {
				row.Name = inv.Hostname
			}
			row.CoreVersion = inv.AgentVersion
			if row.CoreVersion == "" && isMaster {
				row.CoreVersion = version.Version
			}
			if !inv.ObservedAt.IsZero() {
				row.ObservedAt = inv.ObservedAt.UTC().Format(time.RFC3339)
			} else {
				row.ObservedAt = now.Format(time.RFC3339)
			}
			row.Checks = projectConvergeChecks(inv.Checks)
			row.Guests = projectMemberGuests(inv.VMs)
			if inv.Managed != nil {
				row.Join = inv.Managed.Join
				row.Transfer = inv.Managed.Transfer
				row.Restricted = inv.Managed.Restricted
				if !isMaster && inv.Managed.Membership != nil && inv.Managed.Membership.ClusterID == membership.ClusterID {
					claim := inv.Managed.Membership
					rival := claim.MasterHostID == m.HostID && claim.Generation == membership.Generation
					third := claim.MasterHostID != m.HostID && claim.MasterHostID != membership.MasterHostID && claim.Generation > membership.Generation
					if rival || third {
						masterConflict = append(masterConflict, m.HostID)
					}
				}
				if inv.Managed.Promotion != nil && promotionReport == nil {
					promotionReport = &memberPromotionReport{
						HostID: m.HostID,
						Stage:  inv.Managed.Promotion.Stage,
						Status: inv.Managed.Promotion.Status,
						Error:  inv.Managed.Promotion.Error,
					}
				}
			}
		} else if isMaster {
			row.Connection = "fresh"
			row.CoreVersion = version.Version
			row.ObservedAt = now.Format(time.RFC3339)
		}

		if !isMaster {
			row.Access, row.Failures = computeMemberAccess(storageWithAccess, networksWithAccess, m.HostID, now, staleAfter)
			row.Replica = projectMemberReplica(res.ok, res.inv, m, replicaPeak, authorityGen)
		}

		rows = append(rows, row)
	}
	slices.Sort(masterConflict)

	reply(w, http.StatusOK, membersReportResponse{
		ClusterID:      membership.ClusterID,
		ClusterName:    agent.ClusterName(a.store),
		MasterHostID:   membership.MasterHostID,
		Generation:     membership.Generation,
		Authority:      authority,
		Transfer:       agent.ClusterTransferReport(a.store),
		LastTransfer:   lastTransfer,
		LastPromotion:  lastPromotion,
		MasterConflict: masterConflict,
		Promotion:      promotionReport,
		Members:        rows,
		ObservedAt:     now.Format(time.RFC3339),
	})
}

func (s *Service) fallbackLocalInventory(ctx context.Context, store *agent.Store) *protocol.Inventory {
	inv := &protocol.Inventory{
		AgentVersion: version.Version,
		ObservedAt:   time.Now().UTC(),
		Managed: &protocol.ManagedState{
			Join:       agent.ClusterJoinReport(store),
			Transfer:   agent.ClusterTransferReport(store),
			Promotion:  agent.ClusterPromotionReport(store),
			Restricted: agent.ClusterRestrictedReport(store),
		},
	}
	if list, err := s.engine.List(ctx); err == nil {
		for _, vm := range list {
			inv.VMs = append(inv.VMs, protocol.VM{ID: vm.ID, Name: vm.Name, State: vm.State})
		}
	}
	if check := agent.ClusterStorageReconcileCheck(store); check != nil {
		inv.Checks = append(inv.Checks, *check)
	}
	inv.Checks = append(inv.Checks, agent.ClusterConvergeChecks(store)...)
	inv.Checks = append(inv.Checks, agent.ClusterReplicaChecks(store, 5*time.Second)...)
	inv.Checks = append(inv.Checks, agent.ClusterTransferCheck(store)...)
	inv.Checks = append(inv.Checks, agent.ClusterPromotionCheck(store)...)
	inv.Checks = append(inv.Checks, agent.ClusterRestrictedCheck(store)...)
	return inv
}

func projectConvergeChecks(checks []protocol.Check) []memberConvergeCheck {
	out := make([]memberConvergeCheck, 0, len(localClusterConvergeChecks))
	for _, name := range localClusterConvergeChecks {
		c := memberConvergeCheck{Name: name, Status: "unknown"}
		for _, reported := range checks {
			if reported.Name != name {
				continue
			}
			c.Detail = reported.Error
			if reported.Status == "healthy" || reported.Status == "failed" || reported.Status == "degraded" {
				c.Status = reported.Status
			}
		}
		out = append(out, c)
	}
	return out
}

func projectMemberGuests(vms []protocol.VM) memberGuestsView {
	out := memberGuestsView{Known: true, Names: []string{}}
	for _, vm := range vms {
		out.Total++
		if vm.State == "running" {
			out.Running++
		}
		if len(out.Names) < 50 {
			out.Names = append(out.Names, vm.Name)
		}
	}
	return out
}

func projectMemberReplica(fresh bool, inv *protocol.Inventory, member protocol.ClusterMember, peak, authority uint64) *memberReplicaView {
	out := &memberReplicaView{
		AcknowledgedGeneration: member.ReplicaGeneration,
		AcknowledgedAt:         formatRFC3339OrEmpty(member.ReplicaObservedAt),
		Error:                  member.ReplicaError,
		State:                  "unknown",
	}
	if !fresh || inv == nil {
		if out.Error != "" {
			out.State = "refused"
		}
		return out
	}
	if inv.Managed != nil && inv.Managed.Replica != nil {
		r := inv.Managed.Replica
		out.Generation = r.Generation
		out.Digest = r.Digest
		out.Verified = r.Verified
		out.ReceivedAt = formatRFC3339OrEmpty(r.ReceivedAt)
		if r.Error != "" {
			out.Error = r.Error
		}
	}
	if member.ReplicaError != "" {
		out.Error = member.ReplicaError
	}
	switch {
	case out.Error != "":
		out.State = "refused"
	case out.Generation == 0 && out.AcknowledgedGeneration == 0:
		out.State = "awaiting"
	case out.Generation > 0 && !out.Verified:
		out.State = "unverified"
	case out.Generation != out.AcknowledgedGeneration || out.AcknowledgedGeneration < peak || (authority > 0 && (out.AcknowledgedGeneration < authority || out.Generation < authority)):
		out.State = "behind"
	default:
		out.State = "current"
	}
	return out
}

func computeMemberAccess(
	storage []protocol.StorageRegistration,
	networks []protocol.NetworkRegistration,
	hostID string,
	now time.Time,
	staleAfter time.Duration,
) (memberAccessCounts, []memberAccessFailure) {
	counts := memberAccessCounts{}
	failures := []memberAccessFailure{}

	record := func(kind, id, name string, found bool, observed time.Time, errText string) {
		switch {
		case !found || (observed.IsZero() && errText == "awaiting member reconciliation"):
			counts.Pending++
		case errText != "":
			counts.Failed++
			failures = append(failures, memberAccessFailure{Kind: kind, ID: id, Name: name, Error: errText})
		case observed.IsZero() || observed.After(now) || now.Sub(observed) > staleAfter:
			counts.Stale++
		default:
			counts.Healthy++
		}
	}

	for _, st := range storage {
		if st.Tombstone || !protocol.IsClusterSharedStorage(st) {
			continue
		}
		var found bool
		var observed time.Time
		var errText string
		for _, acc := range st.MemberAccess {
			if acc.HostID == hostID {
				found, observed, errText = true, acc.ObservedAt, acc.Error
				break
			}
		}
		record("storage", st.ID, st.Name, found, observed, errText)
	}
	for _, n := range networks {
		if n.Tombstone || !protocol.IsClusterSharedNetwork(n) || n.Kind == "shared" && protocol.LocalBridge(n, hostID) == "" {
			continue
		}
		var found bool
		var observed time.Time
		var errText string
		for _, acc := range n.MemberAccess {
			if acc.HostID == hostID {
				found, observed, errText = true, acc.ObservedAt, acc.Error
				break
			}
		}
		record("network", n.ID, n.Name, found, observed, errText)
	}
	return counts, failures
}

// Cluster usage history (GET /api/local/v1/cluster/stats?range=)

type clusterUsageHost struct {
	HostID           string   `json:"host_id"`
	Hostname         string   `json:"hostname"`
	Connection       string   `json:"connection"`
	Cores            uint32   `json:"cores"`
	Error            string   `json:"error"`
	CPUPercent       *float64 `json:"cpu_percent,omitempty"`
	MemoryUsedBytes  *float64 `json:"memory_used_bytes,omitempty"`
	MemoryTotalBytes *float64 `json:"memory_total_bytes,omitempty"`
}

type clusterUsageResponse struct {
	protocol.StatsHistory
	Hosts []clusterUsageHost `json:"hosts"`
}

func (s *Service) clusterStats(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rng := q.Get("range")
	tier, validRange := protocol.StatsRanges[rng]
	if !validRange || len(q) != 1 || len(q["range"]) != 1 {
		fail(w, http.StatusBadRequest, "range must be live, 10m, 24h, 30d or 1y")
		return
	}
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	selfID := a.store.State.HostID

	type hostStatsResult struct {
		host    clusterUsageHost
		history *protocol.StatsHistory
	}
	liveMembers := make([]protocol.ClusterMember, 0, len(membership.Members))
	for _, m := range membership.Members {
		if m.Status != "ejected" {
			liveMembers = append(liveMembers, m)
		}
	}
	results := make([]hostStatsResult, len(liveMembers))
	var wg sync.WaitGroup
	for i, m := range liveMembers {
		idx := i
		member := m
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := clusterUsageHost{
				HostID:     member.HostID,
				Hostname:   member.Hostname,
				Connection: "unreachable",
			}
			if h.Hostname == "" {
				h.Hostname = member.HostID
			}
			hist, cores, err := s.fetchMemberHostStats(r.Context(), a.store, member, member.HostID == selfID, rng)
			if err != nil {
				if member.HostID == selfID {
					h.Connection = "unknown"
					h.Error = "the host has no usage history to give now"
				} else {
					h.Error = "the host is not reachable from the cluster master"
				}
				results[idx] = hostStatsResult{host: h}
				return
			}
			h.Connection = "fresh"
			if cores == 0 {
				cores = 1
			}
			h.Cores = cores
			h.CPUPercent = lastSeriesValue(hist.Series, "cpu.total")
			h.MemoryUsedBytes = lastSeriesValue(hist.Series, "memory.used")
			h.MemoryTotalBytes = lastSeriesValue(hist.Series, "memory.total")
			results[idx] = hostStatsResult{host: h, history: hist}
		}()
	}
	wg.Wait()

	hosts := make([]clusterUsageHost, 0, len(results))
	var histories []struct {
		h     *protocol.StatsHistory
		cores uint32
	}
	for _, res := range results {
		hosts = append(hosts, res.host)
		if res.history != nil {
			histories = append(histories, struct {
				h     *protocol.StatsHistory
				cores uint32
			}{res.history, res.host.Cores})
		}
	}

	points := tier.Points
	start := time.Now().UTC().Truncate(tier.Step).Add(-time.Duration(points) * tier.Step)
	if len(histories) > 0 {
		first := histories[0].h
		if !first.Start.IsZero() {
			start = first.Start
		}
		if len(first.Series) > 0 {
			points = len(first.Series[0].Values)
		}
	}

	type weighted struct{ sum, weight float64 }
	type counted struct {
		sum float64
		n   int
	}
	cpu := make([]weighted, points)
	memUsed := make([]counted, points)
	memTotal := make([]float64, points)
	diskIO := make([]counted, points)

	for _, item := range histories {
		h := item.h
		cores := float64(item.cores)
		if sCPU := findSeries(h.Series, "cpu.total"); sCPU != nil {
			for i := 0; i < len(sCPU.Values) && i < points; i++ {
				if sCPU.Values[i] != nil {
					cpu[i].sum += *sCPU.Values[i] * cores
					cpu[i].weight += cores
				}
			}
		}
		sUsed := findSeries(h.Series, "memory.used")
		sTotal := findSeries(h.Series, "memory.total")
		if sUsed != nil && sTotal != nil {
			for i := 0; i < len(sUsed.Values) && i < len(sTotal.Values) && i < points; i++ {
				if sUsed.Values[i] != nil && sTotal.Values[i] != nil {
					memUsed[i].sum += *sUsed.Values[i]
					memUsed[i].n++
					memTotal[i] += *sTotal.Values[i]
				}
			}
		}
		for _, ser := range h.Series {
			if ser.Group != "disk" || ser.Unit != "bytes_per_second" {
				continue
			}
			for i := 0; i < len(ser.Values) && i < points; i++ {
				if ser.Values[i] != nil {
					diskIO[i].sum += *ser.Values[i]
					diskIO[i].n++
				}
			}
		}
	}

	cpuVals := make([]*float64, points)
	usedVals := make([]*float64, points)
	totalVals := make([]*float64, points)
	pctVals := make([]*float64, points)
	ioVals := make([]*float64, points)
	for i := 0; i < points; i++ {
		if cpu[i].weight > 0 {
			v := cpu[i].sum / cpu[i].weight
			cpuVals[i] = &v
		}
		if memUsed[i].n > 0 {
			u := memUsed[i].sum
			t := memTotal[i]
			usedVals[i] = &u
			totalVals[i] = &t
			if t > 0 {
				p := 100.0 * u / t
				pctVals[i] = &p
			}
		}
		if diskIO[i].n > 0 {
			d := diskIO[i].sum
			ioVals[i] = &d
		}
	}

	reply(w, http.StatusOK, clusterUsageResponse{
		StatsHistory: protocol.StatsHistory{
			Object:      "cluster",
			ID:          membership.ClusterID,
			Range:       rng,
			StepSeconds: int(tier.Step / time.Second),
			Start:       start,
			Series: []protocol.StatsSeries{
				{Key: "cpu.total", Group: "cpu", Label: "CPU", Unit: "percent", Values: cpuVals},
				{Key: "memory.used", Group: "memory", Label: "Used", Unit: "bytes", Values: usedVals},
				{Key: "memory.total", Group: "memory", Label: "Total", Unit: "bytes", Values: totalVals},
				{Key: "memory.percent", Group: "memory", Label: "Memory", Unit: "percent", Values: pctVals},
				{Key: "disk.total", Group: "disk", Label: "Storage I/O", Unit: "bytes_per_second", Values: ioVals},
			},
		},
		Hosts: hosts,
	})
}

func (s *Service) fetchMemberHostStats(ctx context.Context, store *agent.Store, member protocol.ClusterMember, local bool, rng string) (*protocol.StatsHistory, uint32, error) {
	query := "object=host&range=" + url.QueryEscape(rng)
	var body []byte
	var cores uint32
	if local {
		req := httptest.NewRequest(http.MethodGet, "http://local/stats?"+query, nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		agent.StatsHandler(s.cfg.AgentStateDir, store).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			return nil, 0, fmt.Errorf("local stats HTTP %d", rec.Code)
		}
		body = rec.Body.Bytes()
		if inv := agent.LastInventory(s.cfg.AgentStateDir); inv != nil && inv.CPUCount > 0 {
			cores = uint32(inv.CPUCount)
		} else {
			cores = uint32(runtime.NumCPU())
		}
	} else {
		pCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		status, _, raw, err := agent.PeerHostObservation(pCtx, store, member.HostID, "stats", query)
		if err != nil || status != http.StatusOK {
			return nil, 0, fmt.Errorf("member stats unavailable: %v", err)
		}
		body = raw
	}
	var hist protocol.StatsHistory
	if err := json.Unmarshal(body, &hist); err != nil {
		return nil, 0, err
	}
	if cores == 0 {
		for _, ser := range hist.Series {
			if strings.HasPrefix(ser.Key, "cpu.core.") {
				cores++
			}
		}
	}
	return &hist, cores, nil
}

func findSeries(series []protocol.StatsSeries, key string) *protocol.StatsSeries {
	for i := range series {
		if series[i].Key == key {
			return &series[i]
		}
	}
	return nil
}

func lastSeriesValue(series []protocol.StatsSeries, key string) *float64 {
	s := findSeries(series, key)
	if s == nil {
		return nil
	}
	for i := len(s.Values) - 1; i >= 0; i-- {
		if s.Values[i] != nil {
			v := *s.Values[i]
			return &v
		}
	}
	return nil
}
