// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// These routes let an operator at the host console manage the cluster without a Controller.
// Each one journals the same Command a Controller would send, so Core's executors run it
// unchanged; the operation_id is the request_id and the journal is the only record.
var clusterRequestID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

func (s *Service) clusterAgent(w http.ResponseWriter) *runningAgent {
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil || a.store.State.HostID == "" {
		fail(w, http.StatusConflict, "enroll this Core before using cluster commands")
		return nil
	}
	return a
}

func (s *Service) requestCluster(ctx context.Context, request agent.ClusterCommandRequest) (agent.ClusterCommandResponse, error) {
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	if err == nil && a.hostID != "" {
		startHandoffAgent(s.ctx, s.cfg.AgentStateDir, a)
	}
	if err == nil && a.hostID == "" {
		err = errBackupNotEnrolled
	}
	if err != nil {
		handoffAgents.Unlock()
		return agent.ClusterCommandResponse{}, err
	}
	done, requests := a.done, a.clusterCommands
	handoffAgents.Unlock()
	request.Reply = make(chan agent.ClusterCommandResponse, 1)
	select {
	case requests <- request:
	case <-done:
		return agent.ClusterCommandResponse{}, errors.New("Core agent stopped")
	case <-ctx.Done():
		return agent.ClusterCommandResponse{}, ctx.Err()
	}
	select {
	case response := <-request.Reply:
		return response, response.Err
	case <-done:
		return agent.ClusterCommandResponse{}, errors.New("Core agent stopped")
	case <-ctx.Done():
		return agent.ClusterCommandResponse{}, ctx.Err()
	}
}

func writeClusterError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errBackupNotEnrolled), errors.Is(err, agent.ErrClusterCommandConflict):
		fail(w, http.StatusConflict, err.Error())
	case errors.Is(err, agent.ErrClusterCommandInvalid):
		fail(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, agent.ErrClusterCommandNotFound):
		fail(w, http.StatusNotFound, err.Error())
	default:
		fail(w, http.StatusServiceUnavailable, "cluster command unavailable")
	}
}

// submitClusterCommand answers 202 for a newly journaled command and 200 for an exact replay.
func (s *Service) submitClusterCommand(w http.ResponseWriter, r *http.Request, cmd protocol.Command) {
	response, err := s.requestCluster(r.Context(), agent.ClusterCommandRequest{Command: &cmd})
	if err != nil {
		writeClusterError(w, err)
		return
	}
	status := http.StatusAccepted
	if response.Replayed {
		status = http.StatusOK
	}
	reply(w, status, response.Operation)
}

// clusterCommandKnown reports whether the journal already holds the request, so an exact
// retry is answered as a replay instead of being re-judged against state it has changed.
func (s *Service) clusterCommandKnown(ctx context.Context, requestID string) bool {
	_, err := s.requestCluster(ctx, agent.ClusterCommandRequest{OperationID: requestID})
	return err == nil
}

func confirmClusterName(w http.ResponseWriter, a *runningAgent, confirmation string) bool {
	if name := agent.ClusterName(a.store); name == "" || confirmation != name {
		fail(w, http.StatusBadRequest, "confirmation must be the cluster name")
		return false
	}
	return true
}

func (s *Service) clusterPromotionPreflight(w http.ResponseWriter, r *http.Request) {
	if !decode(w, r, &struct{}{}) {
		return
	}
	if a := s.clusterAgent(w); a != nil {
		reply(w, http.StatusOK, agent.ClusterPromotionPreflight(r.Context(), a.store, "", 20*time.Second))
	}
}

func (s *Service) clusterPromote(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID    string   `json:"request_id"`
		Confirmation string   `json:"confirmation"`
		FenceHostIDs []string `json:"fence_host_ids"`
	}
	if !decode(w, r, &v) {
		return
	}
	fence := slices.Clone(v.FenceHostIDs)
	slices.Sort(fence)
	fence = slices.Compact(fence)
	if !clusterRequestID.MatchString(v.RequestID) || len(fence) == 0 || fence[0] == "" {
		fail(w, http.StatusBadRequest, "request_id and fence_host_ids are required")
		return
	}
	a := s.clusterAgent(w)
	if a == nil || !confirmClusterName(w, a, v.Confirmation) {
		return
	}
	s.submitClusterCommand(w, r, protocol.Command{OperationID: v.RequestID, Kind: "cluster-promote", Cluster: &protocol.ClusterCommand{
		RequestID: v.RequestID, Action: "promote", MemberHostID: a.store.State.HostID, FenceConfirmed: true, FenceHostIDs: fence}})
}

func (s *Service) clusterMaster(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID       string `json:"request_id"`
		HostID          string `json:"host_id"`
		Confirmation    string `json:"confirmation"`
		ExpectedVersion uint64 `json:"expected_version,omitempty"`
	}
	if !decode(w, r, &v) {
		return
	}
	if !clusterRequestID.MatchString(v.RequestID) || v.HostID == "" || len(v.HostID) > 128 {
		fail(w, http.StatusBadRequest, "request_id and host_id are required")
		return
	}
	a := s.clusterAgent(w)
	if a == nil || !confirmClusterName(w, a, v.Confirmation) {
		return
	}
	if v.ExpectedVersion != 0 && !s.clusterCommandKnown(r.Context(), v.RequestID) {
		membership, err := agent.Membership(a.store)
		if err != nil {
			fail(w, http.StatusServiceUnavailable, "cluster membership is unavailable")
			return
		}
		if membership.Generation != v.ExpectedVersion {
			fail(w, http.StatusConflict, "the cluster's members changed since you loaded this page; reload and try again")
			return
		}
	}
	s.submitClusterCommand(w, r, protocol.Command{OperationID: v.RequestID, Kind: "cluster-transfer", Cluster: &protocol.ClusterCommand{
		RequestID: v.RequestID, Action: "master-change", Membership: protocol.ClusterMembership{MasterHostID: a.store.State.HostID}, MemberHostID: v.HostID, ExpectedVersion: v.ExpectedVersion}})
}

func (s *Service) clusterEject(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID       string `json:"request_id"`
		Confirmation    string `json:"confirmation"`
		ExpectedVersion uint64 `json:"expected_version,omitempty"`
	}
	if !decode(w, r, &v) {
		return
	}
	hostID := r.PathValue("host_id")
	if !clusterRequestID.MatchString(v.RequestID) || hostID == "" || len(hostID) > 128 {
		fail(w, http.StatusBadRequest, "request_id and host_id are required")
		return
	}
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	self := a.store.State.HostID
	if !s.clusterCommandKnown(r.Context(), v.RequestID) {
		membership, err := agent.Membership(a.store)
		if err != nil {
			fail(w, http.StatusServiceUnavailable, "cluster membership is unavailable")
			return
		}
		if membership.MasterHostID != self {
			fail(w, http.StatusConflict, "only the cluster master can eject a member")
			return
		}
		if v.ExpectedVersion != 0 && membership.Generation != v.ExpectedVersion {
			fail(w, http.StatusConflict, "the cluster's members changed since you loaded this page; reload and try again")
			return
		}
		i := slices.IndexFunc(membership.Members, func(m protocol.ClusterMember) bool { return m.HostID == hostID })
		if i < 0 {
			fail(w, http.StatusConflict, "host is not a member of this cluster")
			return
		}
		want := membership.Members[i].Hostname
		if want == "" {
			want = hostID
		}
		if v.Confirmation != want {
			fail(w, http.StatusBadRequest, "confirmation must be the member's hostname")
			return
		}
	}
	s.submitClusterCommand(w, r, protocol.Command{OperationID: v.RequestID, Kind: "cluster-transfer", Cluster: &protocol.ClusterCommand{
		RequestID: v.RequestID, Action: "eject", Membership: protocol.ClusterMembership{MasterHostID: self}, MemberHostID: hostID, ExpectedVersion: v.ExpectedVersion}})
}

// clusterInvitation runs on the target cluster's master. The response carries a single-use
// credential: it is returned to the caller and never logged.
func (s *Service) clusterInvitation(w http.ResponseWriter, r *http.Request) {
	var v struct {
		MemberHostID string `json:"member_host_id"`
		MasterURL    string `json:"master_url"`
	}
	if !decode(w, r, &v) {
		return
	}
	if v.MemberHostID == "" || len(v.MemberHostID) > 128 || (v.MasterURL != "" && !validHTTPSOrigin(v.MasterURL)) {
		fail(w, http.StatusBadRequest, "member_host_id is required and master_url must be an HTTPS origin")
		return
	}
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	invitation, err := agent.CreateClusterJoinInvitation(a.store, v.MasterURL, v.MemberHostID)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	reply(w, http.StatusOK, invitation)
}

// clusterJoinInvitation runs on the joining host and journals the join; Run performs it.
func (s *Service) clusterJoinInvitation(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID    string `json:"request_id"`
		MasterURL    string `json:"master_url"`
		ClusterCAPEM string `json:"cluster_ca_pem"`
		Invitation   string `json:"invitation"`
		PeerOrigin   string `json:"peer_origin"`
	}
	if !decode(w, r, &v) {
		return
	}
	if !clusterRequestID.MatchString(v.RequestID) || !validHTTPSOrigin(v.MasterURL) || (v.PeerOrigin != "" && !validHTTPSOrigin(v.PeerOrigin)) ||
		!x509.NewCertPool().AppendCertsFromPEM([]byte(v.ClusterCAPEM)) || v.Invitation == "" {
		fail(w, http.StatusBadRequest, "request_id, master_url, cluster_ca_pem and invitation are required")
		return
	}
	s.enrollMu.Lock()
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	if err != nil {
		handoffAgents.Unlock()
		s.enrollMu.Unlock()
		fail(w, http.StatusServiceUnavailable, "this host's Nex Core state is unavailable; try again shortly")
		return
	}
	if a.store.State.HostID == "" {
		handoffAgents.Unlock()
		s.enrollMu.Unlock()
		fail(w, http.StatusConflict, "call POST /api/local/v1/cluster/join-csr first to assign this host's identity before minting and redeeming an invitation")
		return
	}
	a.hostID = a.store.State.HostID
	startHandoffAgent(s.ctx, s.cfg.AgentStateDir, a)
	handoffAgents.Unlock()
	s.enrollMu.Unlock()
	// The same guard the Controller command path uses, before anything is journaled.
	if !s.clusterCommandKnown(r.Context(), v.RequestID) {
		if err := agent.ClusterJoinPrecheck(r.Context(), a.store, vmhost.NewManaged(filepath.Join(s.cfg.AgentStateDir, vmhost.JournalDir))); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		if v.PeerOrigin == "" {
			origin, err := agent.OwnPeerOrigin()
			if err != nil {
				fail(w, http.StatusConflict, "this host cannot work out its own peer address; pass -peer-origin https://ADDRESS:9444 (API: peer_origin): "+err.Error())
				return
			}
			v.PeerOrigin = origin
		}
	} else if v.PeerOrigin == "" {
		// A retry of a defaulted join: the journal already holds the address it used, so
		// answer with that operation rather than working the address out again.
		response, err := s.requestCluster(r.Context(), agent.ClusterCommandRequest{OperationID: v.RequestID})
		if err != nil {
			writeClusterError(w, err)
			return
		}
		reply(w, http.StatusOK, response.Operation)
		return
	}
	s.submitClusterCommand(w, r, protocol.Command{OperationID: v.RequestID, Kind: "cluster-join", Cluster: &protocol.ClusterCommand{
		RequestID: v.RequestID, Action: "join", MemberHostID: a.store.State.HostID, MasterURL: v.MasterURL, ClusterCAPEM: v.ClusterCAPEM, Invitation: v.Invitation, PeerOrigin: v.PeerOrigin}})
}

func (s *Service) clusterOperation(w http.ResponseWriter, r *http.Request) {
	response, err := s.requestCluster(r.Context(), agent.ClusterCommandRequest{OperationID: r.PathValue("operation_id")})
	if err != nil {
		writeClusterError(w, err)
		return
	}
	reply(w, http.StatusOK, response.Operation)
}
