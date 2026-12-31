// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/version"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("POST /api/local/v1/cluster/initialize", s.auth(s.clusterInitialize))
		m.HandleFunc("GET /api/local/v1/cluster/join-requirements", s.auth(s.clusterJoinRequirements))
		m.HandleFunc("POST /api/local/v1/cluster/join-check", s.auth(s.clusterJoinCheck))
	})
}

type clusterInitReceipt struct {
	RequestID     string `json:"request_id"`
	RequestedName string `json:"requested_name"`
	Completed     bool   `json:"completed,omitempty"`
	HostID        string `json:"host_id,omitempty"`
	ClusterID     string `json:"cluster_id,omitempty"`
	ClusterName   string `json:"cluster_name,omitempty"`
	Role          string `json:"role,omitempty"`
}

func (s *Service) clusterInitReceiptPath() string {
	return filepath.Join(s.cfg.AgentStateDir, "cluster/init.json")
}

// clusterInitialize turns a never-enrolled host into the master of a Controller-free cluster,
// generating its durable identity, cluster CA and membership, and starting the embedded agent.
func (s *Service) clusterInitialize(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID   string `json:"request_id"`
		ClusterName string `json:"cluster_name"`
	}
	if !decode(w, r, &v) {
		return
	}
	if !strictClusterRequestID.MatchString(v.RequestID) || (v.ClusterName != "" && (!protocol.ValidResourceName(v.ClusterName) || len(strings.TrimSpace(v.ClusterName)) > 120)) {
		fail(w, http.StatusBadRequest, "a stable request_id is required and cluster_name must be a valid name")
		return
	}
	s.enrollMu.Lock()
	defer s.enrollMu.Unlock()

	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "this host's Nex Core state is unavailable; try again shortly")
		return
	}

	var saved clusterInitReceipt
	resuming := false
	if readPrivate(s.clusterInitReceiptPath(), &saved) == nil && saved.RequestID != "" {
		if saved.RequestID == v.RequestID && saved.RequestedName == v.ClusterName {
			if saved.Completed && saved.HostID != "" && saved.HostID == a.store.State.HostID {
				m, mErr := agent.Membership(a.store)
				if mErr != nil || m.ClusterID != saved.ClusterID || m.MasterHostID != a.store.State.HostID {
					reply(w, http.StatusConflict, map[string]string{
						"error":   "this Core already has a cluster identity",
						"host_id": a.store.State.HostID,
					})
					return
				}
				handoffAgents.Lock()
				a.hostID = a.store.State.HostID
				startHandoffAgent(s.ctx, s.cfg.AgentStateDir, a)
				handoffAgents.Unlock()
				reply(w, http.StatusOK, map[string]string{
					"host_id":      saved.HostID,
					"cluster_id":   saved.ClusterID,
					"cluster_name": saved.ClusterName,
					"role":         saved.Role,
				})
				return
			}
			resuming = true
		} else if a.store.State.HostID != "" {
			reply(w, http.StatusConflict, map[string]string{
				"error":   "this Core already has a cluster identity",
				"host_id": a.store.State.HostID,
			})
			return
		} else {
			fail(w, http.StatusConflict, "another cluster initialization request is already pending")
			return
		}
	}

	if !resuming {
		if _, err := os.Lstat(filepath.Join(s.cfg.DataDir, "recovery-preparation.json")); !os.IsNotExist(err) {
			fail(w, http.StatusConflict, "this host is being prepared to recover a Controller; finish that recovery first")
			return
		}
		s.mu.Lock()
		hasDeployment := len(s.operations) > 0
		s.mu.Unlock()
		if hasDeployment {
			fail(w, http.StatusConflict, "this host already has a Controller deployment; finish or recover that deployment first")
			return
		}

		if a.store.State.HostID != "" {
			if a.store.State.Controller != "" {
				reply(w, http.StatusConflict, map[string]string{
					"error":   "this Core already has a cluster identity",
					"host_id": a.store.State.HostID,
				})
				return
			}
			if m, mErr := agent.Membership(a.store); mErr == nil && m.MasterHostID != "" {
				reply(w, http.StatusConflict, map[string]string{
					"error":   "this Core already has a cluster identity",
					"host_id": a.store.State.HostID,
				})
				return
			}
		}

		// Persist the request intent before creating membership so a crash or failed final
		// receipt write can be resumed safely on retry with the same request_id.
		intent := clusterInitReceipt{
			RequestID:     v.RequestID,
			RequestedName: v.ClusterName,
		}
		if err := savePrivate(s.clusterInitReceiptPath(), intent); err != nil {
			fail(w, http.StatusInternalServerError, "the new cluster could not be saved on this host")
			return
		}
	}

	membership, err := agent.InitializeStandaloneCluster(a.store, v.ClusterName)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}

	handoffAgents.Lock()
	a.hostID = a.store.State.HostID
	startHandoffAgent(s.ctx, s.cfg.AgentStateDir, a)
	handoffAgents.Unlock()

	resolvedName := agent.ClusterName(a.store)
	receipt := clusterInitReceipt{
		RequestID:     v.RequestID,
		RequestedName: v.ClusterName,
		Completed:     true,
		HostID:        a.store.State.HostID,
		ClusterID:     membership.ClusterID,
		ClusterName:   resolvedName,
		Role:          "master",
	}
	if err := savePrivate(s.clusterInitReceiptPath(), receipt); err != nil {
		fail(w, http.StatusInternalServerError, "the new cluster could not be saved on this host")
		return
	}

	reply(w, http.StatusOK, map[string]string{
		"host_id":      receipt.HostID,
		"cluster_id":   receipt.ClusterID,
		"cluster_name": receipt.ClusterName,
		"role":         receipt.Role,
	})
}

type joinNetworkRequirement struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	VLAN   int    `json:"vlan"`
	Uplink string `json:"uplink"`
}

type joinRequirementsPayload struct {
	ClusterID        string                   `json:"cluster_id"`
	ClusterName      string                   `json:"cluster_name"`
	MasterHostID     string                   `json:"master_host_id"`
	CoreVersion      string                   `json:"core_version"`
	UplinkDetection  bool                     `json:"uplink_detection"`
	CPUBaselineModel string                   `json:"cpu_baseline_model"`
	Networks         []joinNetworkRequirement `json:"networks"`
}

func (s *Service) clusterJoinRequirements(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	networks := []joinNetworkRequirement{}
	if applied, err := vmhost.NewManaged(filepath.Join(s.cfg.AgentStateDir, vmhost.JournalDir)).AppliedNetworks(); err == nil {
		for _, n := range applied {
			if n.Tombstone || !protocol.IsClusterSharedNetwork(n) || n.VLAN <= 0 {
				continue
			}
			networks = append(networks, joinNetworkRequirement{
				ID:     n.ID,
				Name:   n.Name,
				VLAN:   n.VLAN,
				Uplink: n.Uplink,
			})
		}
	}
	baselineModel := ""
	if inv := agent.LastInventory(s.cfg.AgentStateDir); inv != nil && inv.CPUBaseline != nil {
		baselineModel = inv.CPUBaseline.Model
	}
	reply(w, http.StatusOK, joinRequirementsPayload{
		ClusterID:        membership.ClusterID,
		ClusterName:      agent.ClusterName(a.store),
		MasterHostID:     membership.MasterHostID,
		CoreVersion:      version.Version,
		UplinkDetection:  true,
		CPUBaselineModel: baselineModel,
		Networks:         networks,
	})
}

type joinCheckRow struct {
	Check   string `json:"check"`
	Subject string `json:"subject"`
	Result  string `json:"result"`
	Detail  string `json:"detail"`
}

type joinCheckResponse struct {
	HostID   string         `json:"host_id"`
	Hostname string         `json:"hostname"`
	Eligible bool           `json:"eligible"`
	Rows     []joinCheckRow `json:"rows"`
}

func invalidJoinUplink(u string) bool {
	if u == "" {
		return false
	}
	if len(u) > 15 {
		return true
	}
	for i := 0; i < len(u); i++ {
		b := u[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.' || b == ':' || b == '-'
		if !ok {
			return true
		}
	}
	return false
}

// clusterJoinCheck compares this host against the target cluster master's requirements.
// It runs on any host (enrolled or never-enrolled) and changes nothing.
func (s *Service) clusterJoinCheck(w http.ResponseWriter, r *http.Request) {
	var want joinRequirementsPayload
	if !decodeLimit(w, r, 256<<10, &want) {
		return
	}
	if want.ClusterID == "" || want.CoreVersion == "" || len(want.Networks) > 512 {
		fail(w, http.StatusBadRequest, "the cluster master's join requirements are required, as GET /cluster/join-requirements answers them")
		return
	}
	for _, n := range want.Networks {
		if n.VLAN < 1 || n.VLAN > 4094 || invalidJoinUplink(n.Uplink) {
			fail(w, http.StatusBadRequest, "the cluster master's join requirements are required, as GET /cluster/join-requirements answers them")
			return
		}
	}

	hostname, _ := os.Hostname()
	var hostID, clusterID string
	var a *runningAgent
	handoffAgents.Lock()
	found, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err == nil && found != nil && found.store != nil {
		a = found
		hostID = found.store.State.HostID
		clusterID = found.store.State.ClusterID
		if m, mErr := agent.Membership(found.store); mErr == nil && m.ClusterID != "" {
			clusterID = m.ClusterID
		}
	}

	rows := []joinCheckRow{}
	add := func(check, subject, result, detail string) {
		rows = append(rows, joinCheckRow{Check: check, Subject: subject, Result: result, Detail: detail})
	}

	identity := hostID != ""
	if identity {
		add("identity", hostname, "compatible", "host ID "+hostID)
	} else {
		add("identity", hostname, "compatible", "call POST /api/local/v1/cluster/join-csr to assign this host's identity before minting an invitation")
	}

	if version.Version == want.CoreVersion {
		add("version", version.Display(), "compatible", "same Nex Core version as the cluster master")
	} else {
		add("version", version.Display(), "will_not_converge", fmt.Sprintf("the cluster master runs Nex Core %s; update one of them so both run the same version", version.DisplayOf(want.CoreVersion)))
	}

	if !identity {
		add("membership", hostname, "compatible", "this host has no cluster records, VMs or storage registrations yet")
	} else if hostID == want.MasterHostID {
		add("membership", hostname, "refuses_join", "this host is the cluster master itself")
	} else if clusterID == want.ClusterID {
		name := want.ClusterName
		if name == "" {
			name = "this cluster"
		}
		add("membership", hostname, "refuses_join", "this host is already in "+name)
	} else if preErr := agent.ClusterJoinPrecheck(r.Context(), a.store, vmhost.NewManaged(filepath.Join(s.cfg.AgentStateDir, vmhost.JournalDir))); preErr != nil {
		check := "membership"
		reason := preErr.Error()
		switch {
		case strings.Contains(reason, "managed VMs"):
			check = "vms"
		case strings.Contains(reason, "remote storage"):
			check = "storage"
		}
		add(check, hostname, "refuses_join", reason)
	} else {
		add("membership", hostname, "compatible", "master of its own single-host cluster with no other live members")
	}

	inv := agent.LastInventory(s.cfg.AgentStateDir)
	nicSet, hasLinkUp := observedHostNICs(inv)
	for _, n := range want.Networks {
		vlan := fmt.Sprintf("VLAN %d", n.VLAN)
		if !identity {
			add("uplink", vlan, "unknown", "this host has not observed its network interfaces yet; check again once it has its identity")
			continue
		}
		if n.Uplink != "" && nicSet[n.Uplink] {
			add("uplink", vlan, "compatible", n.Uplink+" present")
		} else if want.UplinkDetection && hasLinkUp {
			add("uplink", vlan, "compatible", "uplink is detected after the host joins")
		} else {
			add("uplink", vlan, "will_not_converge", "no connected network port for this VLAN; choose one after the host joins")
		}
	}

	if want.CPUBaselineModel != "" {
		if !identity || inv == nil || len(inv.CPUModels) == 0 {
			add("cpu", want.CPUBaselineModel, "unknown", "this host has not observed its CPU models yet; check again once it has its identity")
		} else if slices.Contains(inv.CPUModels, want.CPUBaselineModel) {
			add("cpu", want.CPUBaselineModel, "compatible", "the cluster CPU baseline is available on this host")
		} else {
			add("cpu", want.CPUBaselineModel, "will_not_converge", "this host does not report the cluster CPU baseline model")
		}
	}

	eligible := true
	for _, row := range rows {
		if row.Result == "refuses_join" {
			eligible = false
			break
		}
	}
	reply(w, http.StatusOK, joinCheckResponse{
		HostID:   hostID,
		Hostname: hostname,
		Eligible: eligible,
		Rows:     rows,
	})
}

func observedHostNICs(inv *protocol.Inventory) (map[string]bool, bool) {
	names := map[string]bool{}
	linkUp := false
	if inv != nil && len(inv.NICs) > 0 {
		for _, nic := range inv.NICs {
			if nic.Name != "" {
				names[nic.Name] = true
			}
			if nic.State == "up" && (nic.Kind == "" || nic.Kind == "physical" || nic.Kind == "bond") {
				linkUp = true
			}
		}
		return names, linkUp
	}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			names[iface.Name] = true
			if iface.Flags&net.FlagUp != 0 {
				linkUp = true
			}
		}
	}
	return names, linkUp
}
