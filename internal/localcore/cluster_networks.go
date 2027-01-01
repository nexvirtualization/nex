// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"cmp"
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("GET /api/local/v1/cluster/networks", s.auth(s.listClusterNetworks))
		m.HandleFunc("POST /api/local/v1/cluster/networks", s.auth(s.createClusterNetwork))
		m.HandleFunc("PATCH /api/local/v1/cluster/networks/{id}", s.auth(s.updateClusterNetwork))
		m.HandleFunc("DELETE /api/local/v1/cluster/networks/{id}", s.auth(s.deleteClusterNetwork))
		m.HandleFunc("PUT /api/local/v1/cluster/networks/{id}/host-uplinks/{host_id}", s.auth(s.mapClusterNetworkUplink))
		m.HandleFunc("PUT /api/local/v1/cluster/networks/{id}/host-transports/{host_id}", s.auth(s.mapClusterNetworkTransport))
		m.HandleFunc("GET /api/local/v1/cluster/host-networks", s.auth(s.listClusterHostNetworks))
		m.HandleFunc("GET /api/local/v1/cluster/network-interfaces", s.auth(s.listClusterNetworkInterfaces))
		m.HandleFunc("POST /api/local/v1/cluster/network-operations/{parent}/transport", s.auth(s.resumeBondNetworkTransport))
		m.HandleFunc("POST /api/local/v1/cluster/network-operations/{parent}/cancel", s.auth(s.cancelBondNetworkOperation))
	})
}

type createClusterNetworkRequest struct {
	RequestID   string                   `json:"request_id"`
	ClusterID   string                   `json:"cluster_id"`
	HostID      string                   `json:"host_id"`
	Name        string                   `json:"name"`
	Kind        string                   `json:"kind"`
	Uplink      string                   `json:"uplink,omitempty"`
	VLAN        int                      `json:"vlan,omitempty"`
	MTU         int                      `json:"mtu,omitempty"`
	HostUplinks []protocol.HostUplink    `json:"host_uplinks,omitempty"`
	Private     *protocol.PrivateNetwork `json:"private,omitempty"`
	Bridges     []protocol.HostBridge    `json:"bridges,omitempty"`
	Bond        *protocol.Bond           `json:"bond,omitempty"`
	Path        string                   `json:"path,omitempty"`
	Source      string                   `json:"source,omitempty"`
}

type networkLifecycleRequest struct {
	RequestID          string                   `json:"request_id"`
	ClusterID          string                   `json:"cluster_id"`
	ExpectedGeneration uint64                   `json:"expected_generation"`
	Name               string                   `json:"name,omitempty"`
	MTU                *int                     `json:"mtu,omitempty"`
	Uplink             string                   `json:"uplink,omitempty"`
	Bridges            []protocol.HostBridge    `json:"bridges,omitempty"`
	PrivateBinding     *protocol.PrivateBinding `json:"private_binding,omitempty"`
}

type bondNetworkTransportRequest struct {
	RequestID        string                    `json:"request_id"`
	ClusterID        string                    `json:"cluster_id"`
	ExpectedRevision uint64                    `json:"expected_revision"`
	Bindings         []protocol.PrivateBinding `json:"bindings"`
}

type bondNetworkCancelRequest struct {
	RequestID        string `json:"request_id"`
	ClusterID        string `json:"cluster_id"`
	ExpectedRevision uint64 `json:"expected_revision"`
}

func readyClusterMember(membership protocol.ClusterMembership, hostID string) (protocol.ClusterMember, bool) {
	for _, m := range membership.Members {
		if m.HostID == hostID && m.Status == "ready" {
			return m, true
		}
	}
	return protocol.ClusterMember{}, false
}

func activeClusterMember(membership protocol.ClusterMembership, hostID string) (protocol.ClusterMember, bool) {
	for _, m := range membership.Members {
		if m.HostID == hostID && m.Status != "ejected" {
			return m, true
		}
	}
	return protocol.ClusterMember{}, false
}

// sharedBridgesRefusal says why a shared network cannot use one of rows now, "" when it can: each
// needs a ready host that reports the bridge with a network card in it.
func (s *Service) sharedBridgesRefusal(ctx context.Context, a *runningAgent, membership protocol.ClusterMembership, rows []protocol.HostBridge) string {
	// Leave time to submit the command within the handler's 45-second write deadline.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var checks sync.WaitGroup
	slots := make(chan struct{}, 4)
	refusals := make([]string, len(rows))
	for i, row := range rows {
		if ctx.Err() != nil {
			break
		}
		member, _ := activeClusterMember(membership, row.HostID)
		name := cmp.Or(member.Hostname, row.HostID)
		if member.Status != "ready" {
			refusals[i] = name + " isn't a ready member of this cluster"
			break
		}
		slots <- struct{}{}
		checks.Go(func() {
			defer func() { <-slots }()
			nics, err := agent.HostObservedNICs(ctx, a.store, row.HostID)
			if err != nil {
				refusals[i] = name + "'s network card list is unavailable; try again once it answers"
			} else if err := protocol.BridgeObserved(nics, name, row.Bridge); err != nil {
				refusals[i] = err.Error()
			}
		})
	}
	checks.Wait()
	for _, why := range refusals {
		if why != "" {
			return why
		}
	}
	if ctx.Err() != nil {
		return "The network check did not finish. Try again."
	}
	return ""
}

func (s *Service) listClusterNetworks(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		fail(w, http.StatusBadRequest, "unexpected query parameters")
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	reply(w, http.StatusOK, agent.BuildClusterNetworksView(r.Context(), a.store, membership))
}

func (s *Service) listClusterHostNetworks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for k := range q {
		if k != "host_id" || len(q[k]) != 1 {
			fail(w, http.StatusBadRequest, "unsupported query parameters")
			return
		}
	}
	filterHostID := q.Get("host_id")
	if filterHostID != "" && !validRequestID(filterHostID) {
		fail(w, http.StatusBadRequest, "invalid host_id")
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	view, err := agent.BuildHostNetworksView(r.Context(), a.store, membership, filterHostID)
	if err != nil {
		writeClusterError(w, err)
		return
	}
	reply(w, http.StatusOK, view)
}

func (s *Service) listClusterNetworkInterfaces(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for k := range q {
		if k != "host_id" || len(q[k]) != 1 {
			fail(w, http.StatusBadRequest, "unsupported query parameters")
			return
		}
	}
	filterHostID := q.Get("host_id")
	if filterHostID != "" && !validRequestID(filterHostID) {
		fail(w, http.StatusBadRequest, "invalid host_id")
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	view, err := agent.BuildNetworkInterfacesView(r.Context(), a.store, membership, filterHostID)
	if err != nil {
		writeClusterError(w, err)
		return
	}
	reply(w, http.StatusOK, view)
}

func (s *Service) createClusterNetwork(w http.ResponseWriter, r *http.Request) {
	var body createClusterNetworkRequest
	if !decode(w, r, &body) {
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if !validRequestID(body.RequestID) || !protocol.ValidResourceName(body.Name) || body.ClusterID == "" || body.HostID == "" {
		fail(w, http.StatusBadRequest, "request_id, cluster_id, host_id and valid name required")
		return
	}
	if body.ClusterID != membership.ClusterID {
		fail(w, http.StatusConflict, "cluster_id does not match this cluster")
		return
	}

	if body.Bridges != nil && body.Kind != "shared" {
		fail(w, http.StatusBadRequest, "host bridges apply only to a shared network")
		return
	}

	if body.Bond != nil {
		s.createInlineBondNetwork(w, r, membership, body)
		return
	}

	// The target host journals host-networks-v1 bridge and libvirt registrations.
	if body.Kind == "bridge" || body.Kind == "network" {
		if body.Path != "" || body.Uplink != "" || body.VLAN != 0 || body.MTU != 0 || len(body.HostUplinks) != 0 || body.Private != nil || !agent.ValidLocalNetworkSource(body.Source) {
			fail(w, http.StatusBadRequest, "host network registration needs kind bridge or network and a valid source name")
			return
		}
		if _, ready := readyClusterMember(membership, body.HostID); !ready {
			fail(w, http.StatusConflict, "selected host is not a ready member of this cluster")
			return
		}
		reg := protocol.NetworkRegistration{
			ID:          derivedResourceID("network", membership.ClusterID+"\x00"+body.RequestID),
			ClusterID:   membership.ClusterID,
			HostID:      body.HostID,
			Name:        body.Name,
			Kind:        body.Kind,
			Source:      body.Source,
			OperationID: body.RequestID,
			Status:      "queued",
		}
		cmd := protocol.Command{
			OperationID: body.RequestID,
			Kind:        "network-register",
			Network:     &reg,
		}
		s.queueHostCommand(w, r, body.HostID, cmd)
		return
	}

	// The master handles both shared VLANs and private overlays.
	if body.Kind == "vlan" {
		if body.Path != "" || body.Source != "" || body.Private != nil {
			fail(w, http.StatusBadRequest, "VLAN registration cannot carry path, source, or private settings")
			return
		}
		master := membership.MasterHostID
		reg := protocol.NetworkRegistration{
			ID:          derivedResourceID("network", membership.ClusterID+"\x00"+body.RequestID),
			ClusterID:   membership.ClusterID,
			HostID:      master,
			Name:        body.Name,
			Kind:        "vlan",
			Source:      protocol.GuestBridge(body.Uplink, body.VLAN),
			Uplink:      body.Uplink,
			VLAN:        body.VLAN,
			MTU:         body.MTU,
			Generation:  1,
			OperationID: body.RequestID,
			Status:      "queued",
		}
		if err := protocol.ValidateVLAN(reg); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		seenHosts := map[string]bool{}
		for _, row := range body.HostUplinks {
			row.Method = "manual"
			if row.HostID == master || row.Uplink == "" || seenHosts[row.HostID] || protocol.ValidateHostUplink(row) != nil {
				fail(w, http.StatusBadRequest, "each host uplink must name a distinct cluster member and valid NIC")
				return
			}
			seenHosts[row.HostID] = true
			reg.HostUplinks = append(reg.HostUplinks, row)
		}
		cmd := protocol.Command{
			OperationID: body.RequestID,
			Kind:        "network-register",
			Network:     &reg,
		}
		// Exact replay check before re-checking live host NIC observations.
		if s.clusterCommandKnown(r.Context(), body.RequestID) {
			s.submitClusterCommand(w, r, cmd)
			return
		}
		if _, ready := readyClusterMember(membership, body.HostID); !ready {
			fail(w, http.StatusConflict, "selected host is not a ready member of this cluster")
			return
		}
		extendDeadlines(w, 0, 45*time.Second)
		masterNICs, err := agent.HostObservedNICs(r.Context(), a.store, master)
		if err != nil {
			fail(w, http.StatusConflict, "the cluster master's network card list is unavailable")
			return
		}
		if err := agent.UplinkObserved(masterNICs, reg.Uplink); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		for _, row := range reg.HostUplinks {
			if _, ready := readyClusterMember(membership, row.HostID); !ready {
				fail(w, http.StatusConflict, "mapped host is not a ready member of this cluster")
				return
			}
			memberNICs, err := agent.HostObservedNICs(r.Context(), a.store, row.HostID)
			if err != nil {
				fail(w, http.StatusConflict, "the selected host's network card list is unavailable")
				return
			}
			if err := agent.UplinkObserved(memberNICs, row.Uplink); err != nil {
				fail(w, http.StatusConflict, err.Error())
				return
			}
		}
		s.submitClusterCommand(w, r, cmd)
		return
	}

	if body.Kind == "private" {
		if body.Path != "" || body.Source != "" || body.Uplink != "" || body.VLAN != 0 || body.MTU != 0 || len(body.HostUplinks) != 0 || body.Private == nil || body.Private.VNI != 0 {
			fail(w, http.StatusBadRequest, "private network requires unallocated VNI and transport bindings")
			return
		}
		priv := *body.Private
		if priv.MTU == 0 {
			priv.MTU = 1450
		}
		check := priv
		check.VNI = 1
		if err := protocol.ValidatePrivateNetwork(check); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		master := membership.MasterHostID
		reg := protocol.NetworkRegistration{
			ID:          derivedResourceID("network", membership.ClusterID+"\x00"+body.RequestID),
			ClusterID:   membership.ClusterID,
			HostID:      master,
			Name:        body.Name,
			Kind:        "private",
			Private:     &priv,
			Generation:  1,
			OperationID: body.RequestID,
			Status:      "queued",
		}
		cmd := protocol.Command{
			OperationID: body.RequestID,
			Kind:        "network-register",
			Network:     &reg,
		}
		if s.clusterCommandKnown(r.Context(), body.RequestID) {
			s.submitClusterCommand(w, r, cmd)
			return
		}
		if _, ready := readyClusterMember(membership, body.HostID); !ready {
			fail(w, http.StatusConflict, "selected host is not a ready member of this cluster")
			return
		}
		for _, binding := range priv.Bindings {
			if _, ready := readyClusterMember(membership, binding.HostID); !ready {
				fail(w, http.StatusConflict, "private network transport host is not a ready member of this cluster")
				return
			}
		}
		s.submitClusterCommand(w, r, cmd)
		return
	}

	if body.Kind == "shared" {
		master := membership.MasterHostID
		reg := protocol.NetworkRegistration{
			ID:          derivedResourceID("network", membership.ClusterID+"\x00"+body.RequestID),
			ClusterID:   membership.ClusterID,
			HostID:      master,
			Name:        body.Name,
			Kind:        "shared",
			Uplink:      body.Uplink,
			VLAN:        body.VLAN,
			MTU:         body.MTU,
			HostUplinks: body.HostUplinks,
			Private:     body.Private,
			Bridges:     body.Bridges,
			Generation:  1,
			OperationID: body.RequestID,
			Status:      "queued",
		}
		reg.Source = protocol.LocalBridge(reg, master)
		if body.Path != "" || body.Source != "" {
			fail(w, http.StatusBadRequest, "a shared network carries only a name and its host bridges")
			return
		}
		if err := protocol.ValidateSharedNetwork(reg); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		cmd := protocol.Command{
			OperationID: body.RequestID,
			Kind:        "network-register",
			Network:     &reg,
		}
		if s.clusterCommandKnown(r.Context(), body.RequestID) {
			s.submitClusterCommand(w, r, cmd)
			return
		}
		if _, ready := readyClusterMember(membership, body.HostID); !ready {
			fail(w, http.StatusConflict, "selected host is not a ready member of this cluster")
			return
		}
		extendDeadlines(w, 0, 45*time.Second)
		if refusal := s.sharedBridgesRefusal(r.Context(), a, membership, reg.Bridges); refusal != "" {
			fail(w, http.StatusConflict, refusal)
			return
		}
		s.submitClusterCommand(w, r, cmd)
		return
	}

	fail(w, http.StatusBadRequest, "unsupported network kind")
}

func (s *Service) createInlineBondNetwork(w http.ResponseWriter, r *http.Request, membership protocol.ClusterMembership, body createClusterNetworkRequest) {
	if body.Path != "" || body.Source != "" || body.Uplink != "" || len(body.HostUplinks) != 0 ||
		(body.Kind != "vlan" && body.Kind != "private") ||
		(body.Kind == "vlan" && body.Private != nil) ||
		(body.Kind == "private" && (body.Private == nil || body.Private.VNI != 0 || body.VLAN != 0 || body.MTU != 0)) {
		fail(w, http.StatusBadRequest, "inline bond requires an unallocated VLAN or private network")
		return
	}
	bond := *body.Bond
	if bond.ClusterID != "" && bond.ClusterID != body.ClusterID {
		fail(w, http.StatusBadRequest, "bond belongs to another cluster")
		return
	}
	bond.ClusterID = membership.ClusterID
	if err := protocol.ValidateBondCreateIntent(bond); err != nil {
		fail(w, http.StatusBadRequest, "network name, stable request and unallocated bond member bindings required")
		return
	}
	master := membership.MasterHostID
	masterBound := false
	for _, binding := range bond.Bindings {
		if binding.HostID == master {
			masterBound = true
		}
	}
	if !masterBound {
		fail(w, http.StatusBadRequest, "select bond members on the cluster master")
		return
	}
	network := protocol.NetworkRegistration{
		ClusterID: membership.ClusterID,
		HostID:    master,
		Name:      body.Name,
		Kind:      body.Kind,
		VLAN:      body.VLAN,
		MTU:       body.MTU,
		Private:   body.Private,
	}
	if network.Private != nil {
		settings := *network.Private
		if settings.MTU == 0 {
			settings.MTU = 1450
		}
		network.Private = &settings
	}
	parent := protocol.BondNetworkRequest{
		OperationID: body.RequestID,
		ClusterID:   membership.ClusterID,
		HostID:      master,
		Bond:        bond,
		Network:     network,
	}
	if err := parent.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	cmd := protocol.Command{
		OperationID: body.RequestID,
		Kind:        "bond-network-create",
		BondNetwork: &parent,
	}
	if s.clusterCommandKnown(r.Context(), body.RequestID) {
		s.submitClusterCommand(w, r, cmd)
		return
	}
	if _, ready := readyClusterMember(membership, body.HostID); !ready {
		fail(w, http.StatusConflict, "cluster master or selected host unavailable")
		return
	}
	for _, binding := range bond.Bindings {
		if _, ready := readyClusterMember(membership, binding.HostID); !ready {
			fail(w, http.StatusConflict, "bond member host is not a ready member of this cluster")
			return
		}
	}
	s.submitClusterCommand(w, r, cmd)
}

func (s *Service) updateClusterNetwork(w http.ResponseWriter, r *http.Request) {
	s.clusterNetworkLifecycle(w, r, "update")
}

func (s *Service) deleteClusterNetwork(w http.ResponseWriter, r *http.Request) {
	s.clusterNetworkLifecycle(w, r, "remove")
}

func (s *Service) mapClusterNetworkUplink(w http.ResponseWriter, r *http.Request) {
	s.clusterNetworkLifecycle(w, r, "map")
}

func (s *Service) mapClusterNetworkTransport(w http.ResponseWriter, r *http.Request) {
	s.clusterNetworkLifecycle(w, r, "map-private")
}

func (s *Service) clusterNetworkLifecycle(w http.ResponseWriter, r *http.Request, action string) {
	privateMap := action == "map-private"
	if privateMap {
		action = "map"
	}
	id := r.PathValue("id")
	if !validRequestID(id) {
		fail(w, http.StatusBadRequest, "invalid network ID")
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}

	// On DELETE, check for bodyless/failed-registration discard before decoding the lifecycle body.
	if action == "remove" {
		extendDeadlines(w, 0, 45*time.Second)
		if handled, status, msg := agent.DiscardFailedNetworkRegistration(r.Context(), a.store, membership, id); handled {
			if status == http.StatusOK {
				reply(w, http.StatusOK, map[string]any{"id": id, "deleted": true})
				return
			}
			fail(w, status, msg)
			return
		}
		// If the caller sent no body (e.g. discarding an already-gone failed registration),
		// answer 404 when the network is not registered on the master.
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			fail(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if len(bytes.TrimSpace(rawBody)) == 0 {
			if _, _, _, found := agent.LookupClusterNetwork(r.Context(), a.store, id); !found {
				fail(w, http.StatusNotFound, "network is not registered on this cluster's master")
				return
			}
		}
		r.Body = io.NopCloser(bytes.NewReader(rawBody))
	}

	var body networkLifecycleRequest
	if !decode(w, r, &body) {
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if !validRequestID(body.RequestID) || !validRequestID(body.ClusterID) {
		fail(w, http.StatusBadRequest, "network, cluster_id and stable request_id required")
		return
	}
	if body.ClusterID != membership.ClusterID {
		fail(w, http.StatusConflict, "cluster_id does not match this cluster")
		return
	}

	var mapped *protocol.HostUplink
	var transport *protocol.PrivateBinding
	if privateMap {
		if body.PrivateBinding == nil || body.Uplink != "" {
			fail(w, http.StatusBadRequest, "a private map carries only an explicit transport binding")
			return
		}
		binding := *body.PrivateBinding
		hostID := r.PathValue("host_id")
		if binding.HostID != "" && binding.HostID != hostID {
			fail(w, http.StatusBadRequest, "private transport host does not match the target")
			return
		}
		binding.HostID = hostID
		if !validRequestID(binding.HostID) {
			fail(w, http.StatusBadRequest, "valid target host_id required")
			return
		}
		if err := protocol.ValidatePrivateBinding(binding); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		transport = &binding
	} else if body.PrivateBinding != nil {
		fail(w, http.StatusBadRequest, "private transport bindings require the host-transports operation")
		return
	} else if action == "map" {
		mapped = &protocol.HostUplink{HostID: r.PathValue("host_id"), Uplink: body.Uplink}
		if mapped.Uplink != "" {
			mapped.Method = "manual"
		}
		if !validRequestID(mapped.HostID) || protocol.ValidateHostUplink(*mapped) != nil {
			fail(w, http.StatusBadRequest, "host and an uplink NIC name of at most 10 characters required")
			return
		}
	} else if body.Uplink != "" {
		fail(w, http.StatusBadRequest, "only an uplink map carries an uplink")
		return
	}

	master := membership.MasterHostID
	v := protocol.ResourceLifecycleRequest{
		Resource:           "network",
		Action:             action,
		ResourceID:         id,
		ClusterID:          membership.ClusterID,
		HostID:             master,
		ExpectedGeneration: body.ExpectedGeneration,
		Name:               body.Name,
		MTU:                body.MTU,
		HostUplink:         mapped,
		PrivateBinding:     transport,
		Bridges:            body.Bridges,
	}
	if err := protocol.ValidateResourceLifecycle(v); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	cmd := protocol.Command{
		OperationID:       body.RequestID,
		Kind:              "network-" + action,
		ResourceLifecycle: &v,
	}
	// Exact retry replays even after the network's generation moved or it was removed.
	if s.clusterCommandKnown(r.Context(), body.RequestID) {
		s.submitClusterCommand(w, r, cmd)
		return
	}

	current, status, applied, found := agent.LookupClusterNetwork(r.Context(), a.store, id)
	if !found {
		fail(w, http.StatusNotFound, "network is not registered on this cluster's master")
		return
	}
	if !applied && !(action == "remove" && current.Kind == "private" && (status == "needs_attention" || status == "failed")) {
		fail(w, http.StatusNotFound, "network is not registered on this cluster's master")
		return
	}
	if !protocol.IsClusterSharedNetwork(current) {
		fail(w, http.StatusConflict, "only Core-managed cluster networks support this operation")
		return
	}
	if body.Bridges != nil && current.Kind != "shared" {
		fail(w, http.StatusBadRequest, "host bridges apply only to a shared network")
		return
	}
	if current.Kind == "shared" && action == "map" {
		fail(w, http.StatusBadRequest, "a shared network has no uplinks or transports; edit the network to change its bridges")
		return
	}
	if (transport != nil && current.Kind != "private") || (mapped != nil && current.Kind == "private") {
		fail(w, http.StatusBadRequest, "private networks use typed transport mappings; VLAN networks use uplink mappings")
		return
	}
	if action == "update" && current.Kind != "vlan" && body.MTU != nil {
		fail(w, http.StatusBadRequest, "MTU updates apply only to cluster VLAN networks")
		return
	}
	if protocol.NetworkGeneration(current) != body.ExpectedGeneration {
		fail(w, http.StatusConflict, "the network changed since it was loaded; refresh and try again")
		return
	}
	if body.Bridges != nil {
		// A host whose bridge stays as it is may be off while the others change.
		changed := slices.DeleteFunc(slices.Clone(body.Bridges), func(row protocol.HostBridge) bool { return slices.Contains(current.Bridges, row) })
		extendDeadlines(w, 0, 45*time.Second)
		if refusal := s.sharedBridgesRefusal(r.Context(), a, membership, changed); refusal != "" {
			fail(w, http.StatusConflict, refusal)
			return
		}
	}
	if transport != nil {
		if _, ready := readyClusterMember(membership, transport.HostID); !ready {
			fail(w, http.StatusConflict, "private transport host is not a ready member of this cluster")
			return
		}
	}
	if mapped != nil {
		if _, active := activeClusterMember(membership, mapped.HostID); !active {
			fail(w, http.StatusNotFound, "host not found")
			return
		}
		if mapped.HostID == master {
			fail(w, http.StatusConflict, "the cluster master carries this network on its registered uplink; remove and re-add the network to change it")
			return
		}
		if mapped.Uplink != "" {
			extendDeadlines(w, 0, 45*time.Second)
			nics, err := agent.HostObservedNICs(r.Context(), a.store, mapped.HostID)
			if err != nil {
				fail(w, http.StatusConflict, "the host's network card list is unavailable")
				return
			}
			if err := agent.UplinkObserved(nics, mapped.Uplink); err != nil {
				fail(w, http.StatusConflict, err.Error())
				return
			}
		}
	}
	s.submitClusterCommand(w, r, cmd)
}

func (s *Service) resumeBondNetworkTransport(w http.ResponseWriter, r *http.Request) {
	var body bondNetworkTransportRequest
	if !decode(w, r, &body) {
		return
	}
	parentID := r.PathValue("parent")
	resume := protocol.BondNetworkResumeRequest{
		OperationID:       body.RequestID,
		ParentOperationID: parentID,
		ClusterID:         body.ClusterID,
		ExpectedRevision:  body.ExpectedRevision,
		Bindings:          body.Bindings,
	}
	if !validRequestID(body.RequestID) || resume.Valid() != nil {
		fail(w, http.StatusBadRequest, "parent identity, revision and explicit bond transport bindings required")
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	if body.ClusterID != membership.ClusterID {
		fail(w, http.StatusConflict, "cluster_id does not match this cluster")
		return
	}
	cmd := protocol.Command{
		OperationID:       body.RequestID,
		Kind:              "bond-network-resume",
		BondNetworkResume: &resume,
	}
	if s.clusterCommandKnown(r.Context(), body.RequestID) {
		s.submitClusterCommand(w, r, cmd)
		return
	}
	for _, binding := range body.Bindings {
		if _, ready := readyClusterMember(membership, binding.HostID); !ready {
			fail(w, http.StatusConflict, "transport host is not a ready member of this cluster")
			return
		}
	}
	parents, err := agent.BondNetworkInventory(a.store)
	if err != nil {
		fail(w, http.StatusConflict, "the bond's network status is unavailable")
		return
	}
	valid := false
	for _, parent := range parents {
		if parent.OperationID == parentID && parent.ClusterID == membership.ClusterID &&
			parent.Stage == "waiting-for-transport-address" && parent.Revision == body.ExpectedRevision {
			valid = true
			break
		}
	}
	if !valid {
		fail(w, http.StatusConflict, "Core is not waiting for transport addresses at this revision; refresh its report")
		return
	}
	s.submitClusterCommand(w, r, cmd)
}

func (s *Service) cancelBondNetworkOperation(w http.ResponseWriter, r *http.Request) {
	var body bondNetworkCancelRequest
	if !decode(w, r, &body) {
		return
	}
	parentID := r.PathValue("parent")
	cancelReq := protocol.BondNetworkCancelRequest{
		OperationID:       body.RequestID,
		ParentOperationID: parentID,
		ClusterID:         body.ClusterID,
		ExpectedRevision:  body.ExpectedRevision,
	}
	if !validRequestID(body.RequestID) || cancelReq.Valid() != nil {
		fail(w, http.StatusBadRequest, "parent identity, revision and stable request required")
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	if body.ClusterID != membership.ClusterID {
		fail(w, http.StatusConflict, "cluster_id does not match this cluster")
		return
	}
	cmd := protocol.Command{
		OperationID:       body.RequestID,
		Kind:              "bond-network-cancel",
		BondNetworkCancel: &cancelReq,
	}
	if s.clusterCommandKnown(r.Context(), body.RequestID) {
		s.submitClusterCommand(w, r, cmd)
		return
	}
	parents, err := agent.BondNetworkInventory(a.store)
	if err != nil {
		fail(w, http.StatusConflict, "the bond's network status is unavailable")
		return
	}
	valid := false
	for _, parent := range parents {
		if parent.OperationID == parentID && parent.ClusterID == membership.ClusterID &&
			parent.Status == "needs_attention" && parent.Revision == body.ExpectedRevision {
			valid = true
			break
		}
	}
	if !valid {
		fail(w, http.StatusConflict, "Core has no active bond and network parent at this revision; refresh its report")
		return
	}
	s.submitClusterCommand(w, r, cmd)
}
