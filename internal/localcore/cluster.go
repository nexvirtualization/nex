// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"crypto/x509"
	"net/http"
	"os"
	"path/filepath"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// clusterJoinRequest is deliberately delivered to the joining Core's local authenticated
// endpoint. The Controller may display a one-use offer but does not retain it or perform
// the peer exchange.
type clusterJoinRequest struct {
	MasterURL    string `json:"master_url"`
	ClusterCAPEM string `json:"cluster_ca_pem"`
	Offer        string `json:"offer"`
	PeerOrigin   string `json:"peer_origin,omitempty"`
}

type clusterJoinOfferRequest struct {
	MemberHostID string `json:"member_host_id"`
	MemberCSR    string `json:"member_csr_pem"`
	MasterURL    string `json:"master_url"`
}

// clusterJoinCSR creates the member's private key/CSR before the master issues an offer.
// A never-enrolled host without a Controller deployment or manual recovery preparation is
// assigned its durable host identity here so the master can mint an offer or invitation
// bound to that exact host_id. The key remains in the Core state directory and is never returned.
func (s *Service) clusterJoinCSR(w http.ResponseWriter, r *http.Request) {
	s.enrollMu.Lock()
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	if err != nil {
		handoffAgents.Unlock()
		s.enrollMu.Unlock()
		fail(w, http.StatusConflict, "enroll this Core before requesting a cluster join")
		return
	}
	if a.store.State.HostID == "" {
		if _, statErr := os.Lstat(filepath.Join(s.cfg.DataDir, "recovery-preparation.json")); !os.IsNotExist(statErr) {
			handoffAgents.Unlock()
			s.enrollMu.Unlock()
			fail(w, http.StatusConflict, "this host is being prepared to recover a Controller; finish that recovery first")
			return
		}
		s.mu.Lock()
		hasDeployment := len(s.operations) > 0
		s.mu.Unlock()
		if hasDeployment {
			handoffAgents.Unlock()
			s.enrollMu.Unlock()
			fail(w, http.StatusConflict, "this host already has a Controller deployment; finish or recover that deployment first")
			return
		}
		if err := agent.PrepareUnenrolledJoin(a.store); err != nil {
			handoffAgents.Unlock()
			s.enrollMu.Unlock()
			fail(w, http.StatusConflict, err.Error())
			return
		}
		a.hostID = a.store.State.HostID
	}
	handoffAgents.Unlock()
	s.enrollMu.Unlock()
	if err = agent.ClusterJoinPrecheck(r.Context(), a.store, vmhost.NewManaged(filepath.Join(s.cfg.AgentStateDir, vmhost.JournalDir))); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	csr, err := agent.ClusterJoinCSR(a.store)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	reply(w, http.StatusOK, map[string]string{"host_id": a.store.State.HostID, "csr_pem": csr})
}

// clusterJoinOffer runs only on the selected master. It binds the one-use offer to the
// member host and CSR; the Controller may relay this response but cannot redeem it.
func (s *Service) clusterJoinOffer(w http.ResponseWriter, r *http.Request) {
	var v clusterJoinOfferRequest
	if !decode(w, r, &v) || !validHTTPSOrigin(v.MasterURL) || v.MemberHostID == "" || len(v.MemberHostID) > 128 || len(v.MemberCSR) > 16384 {
		fail(w, http.StatusBadRequest, "member host, CSR and master URL are required")
		return
	}
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		fail(w, http.StatusConflict, "master Core state unavailable")
		return
	}
	ca, offer, err := agent.CreateClusterJoinOffer(a.store, v.MasterURL, v.MemberHostID, v.MemberCSR)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	reply(w, http.StatusOK, map[string]string{"cluster_ca_pem": ca, "offer": offer})
}

func (s *Service) joinCluster(w http.ResponseWriter, r *http.Request) {
	var v clusterJoinRequest
	if !decode(w, r, &v) {
		return
	}
	if !validHTTPSOrigin(v.MasterURL) || (v.PeerOrigin != "" && !validHTTPSOrigin(v.PeerOrigin)) || !x509.NewCertPool().AppendCertsFromPEM([]byte(v.ClusterCAPEM)) || agent.ValidateClusterJoinOffer(v.Offer) != nil {
		fail(w, http.StatusBadRequest, "master_url, cluster_ca_pem and one-use offer are required")
		return
	}
	s.enrollMu.Lock()
	defer s.enrollMu.Unlock()
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil || a.store.State.HostID == "" {
		fail(w, http.StatusConflict, "enroll this Core before joining a cluster")
		return
	}
	// The same guard the Controller command path uses. Refusing here, before the agent is
	// stopped, keeps a refused join free of any side effect.
	if err = agent.ClusterJoinPrecheck(r.Context(), a.store, vmhost.NewManaged(filepath.Join(s.cfg.AgentStateDir, vmhost.JournalDir))); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	handoffAgents.Lock()
	stop, done := a.stop, a.done
	handoffAgents.Unlock()
	if stop != nil {
		stop()
		<-done
	}
	err = agent.JoinClusterPeer(r.Context(), a.store, v.MasterURL, v.ClusterCAPEM, v.Offer)
	if err != nil {
		if stop != nil {
			handoffAgents.Lock()
			startHandoffAgent(s.ctx, s.cfg.AgentStateDir, a)
			handoffAgents.Unlock()
		}
		fail(w, http.StatusConflict, err.Error())
		return
	}
	// The host is a member from here on. The remaining stages are durable and retried by
	// the agent, so the response reports the stage reached instead of a conflict that would
	// tell a caller the join did not happen.
	status := agent.CompleteClusterJoinStages(r.Context(), a.store, v.PeerOrigin)
	handoffAgents.Lock()
	startHandoffAgent(s.ctx, s.cfg.AgentStateDir, a)
	handoffAgents.Unlock()
	reply(w, http.StatusOK, map[string]any{"host_id": a.store.State.HostID, "cluster_id": a.store.State.ClusterID, "join": status})
}

// cluster reports this Core's own membership so a host-local recovery procedure does not
// depend on the Controller to answer which cluster this host belongs to.
func (s *Service) cluster(w http.ResponseWriter, r *http.Request) {
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil || a.store.State.HostID == "" {
		fail(w, http.StatusConflict, "enroll this Core before reading its cluster")
		return
	}
	membership, err := agent.Membership(a.store)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "cluster membership is unavailable")
		return
	}
	role := "member"
	if membership.MasterHostID == a.store.State.HostID {
		role = "master"
	}
	members := membership.Members
	if members == nil {
		members = []protocol.ClusterMember{}
	}
	// Restricted is the answer to "why does nothing start here", and it is exactly the
	// question an operator at the host console asks when no Controller answers.
	reply(w, http.StatusOK, map[string]any{"host_id": a.store.State.HostID, "cluster_id": membership.ClusterID, "cluster_name": agent.ClusterName(a.store), "role": role, "master_host_id": membership.MasterHostID, "members": members, "join": agent.ClusterJoinReport(a.store), "join_retained_bonds": agent.ClusterJoinRetainsBonds(a.store), "transfer": agent.ClusterTransferReport(a.store), "promotion": agent.ClusterPromotionReport(a.store), "restricted": agent.ClusterRestrictedReport(a.store)})
}

var replacePendingJoinInvitation = agent.ReplacePendingJoinInvitation

// clusterJoinRecovery resumes an existing retained-bond join with a fresh master invitation.
func (s *Service) clusterJoinRecovery(w http.ResponseWriter, r *http.Request) {
	var request struct {
		OperationID  string `json:"operation_id"`
		MasterURL    string `json:"master_url"`
		ClusterCAPEM string `json:"cluster_ca_pem"`
		Invitation   string `json:"invitation"`
	}
	if !decode(w, r, &request) {
		return
	}
	if !clusterRequestID.MatchString(request.OperationID) || !validHTTPSOrigin(request.MasterURL) || !x509.NewCertPool().AppendCertsFromPEM([]byte(request.ClusterCAPEM)) || agent.ValidateClusterJoinOffer(request.Invitation) != nil {
		fail(w, http.StatusBadRequest, "operation_id, master_url, cluster_ca_pem and invitation are required")
		return
	}
	s.enrollMu.Lock()
	defer s.enrollMu.Unlock()
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil || a.store.State.HostID == "" {
		fail(w, http.StatusConflict, "enroll this Core before recovering a join")
		return
	}
	status := agent.ClusterJoinReport(a.store)
	if status == nil || status.OperationID != request.OperationID {
		fail(w, http.StatusConflict, "pending join operation does not match")
		return
	}
	handoffAgents.Lock()
	stop, done := a.stop, a.done
	handoffAgents.Unlock()
	if stop != nil {
		stop()
		<-done
	}
	err = replacePendingJoinInvitation(a.store, request.OperationID, request.Invitation, request.MasterURL, request.ClusterCAPEM)
	handoffAgents.Lock()
	startHandoffAgent(s.ctx, s.cfg.AgentStateDir, a)
	handoffAgents.Unlock()
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	status = agent.ClusterJoinReport(a.store)
	if status == nil {
		fail(w, http.StatusServiceUnavailable, "pending join status is unavailable")
		return
	}
	reply(w, http.StatusOK, status)
}
