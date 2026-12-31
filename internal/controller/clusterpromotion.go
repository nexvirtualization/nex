// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"fmt"
	"net/http"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A promotion is what an operator does when the cluster master is gone, so nothing here is
// addressed to the master and nothing here waits for it: the one durable command goes to
// the candidate, which checks replica integrity, replica supremacy, accepted ownership and
// the operator's confirmation that the listed hosts are powered off before it moves
// anything. The Controller's view of the old master is never evidence in either direction.
// Core probes the old master over the cluster network and refuses when it answers.

type clusterPromoteAPIRequest struct {
	RequestID string `json:"request_id"`
	HostID    string `json:"host_id"`
	// Confirmation is the cluster's name, typed.
	Confirmation string `json:"confirmation,omitempty"`
	// FenceConfirmed must be literally true: the operator's statement that the hosts in
	// FenceHostIDs are already powered off. Core never powers anything off and checks the
	// statement against what it can see before it acts.
	FenceConfirmed bool `json:"fence_confirmed,omitempty"`
	// FenceHostIDs is the set of hosts the operator confirms are powered off, which is exactly
	// the set Core's own preflight named in verdict.fence_host_ids. The Controller never
	// computes, completes or corrects it: it carries the operator's confirmation to the
	// candidate verbatim, and Core re-computes the set when the promotion runs and refuses
	// a promotion whose confirmation no longer matches. It is a set, so it is sorted here
	// before it is recorded or sent and a confirmation typed in another order replays.
	FenceHostIDs []string `json:"fence_host_ids"`
}

// clusterPromotePayload is the replay record: the client request plus the cluster it addressed.
type clusterPromotePayload struct {
	ClusterID string `json:"cluster_id"`
	clusterPromoteAPIRequest
}

type clusterPreflightAPIRequest struct {
	HostID string `json:"host_id"`
}

// promotionPreflight implements POST /api/v1/clusters/{id}/master/promote/preflight. It is one
// brokered report round trip to the candidate and stores nothing at all, so it is safe to
// repeat. The cluster master is deliberately not required to be fresh: a preflight is exactly
// what an operator runs when it is gone.
func (c *Controller) promotionPreflight(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster := r.PathValue("id")
	var body clusterPreflightAPIRequest
	if !decode(w, r, &body) {
		return
	}
	if !nameValid(cluster) || !nameValid(body.HostID) {
		fail(w, http.StatusBadRequest, "cluster and the promotion candidate host_id are required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if status, candidateErr := c.clusterPromotionCandidate(tx, cluster, body.HostID, false); candidateErr != nil {
		fail(w, status, candidateErr.Error())
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	result, ok := c.relayClusterRequest(w, r, protocol.ClusterRequest{RequestID: random(), ClusterID: cluster, HostID: body.HostID, Action: "promotion-preflight"})
	if !ok {
		return
	}
	if result.Status != "succeeded" || result.Promotion == nil {
		refusal := result.Error
		if refusal == "" {
			refusal = "the host chosen as the new master could not check whether it can take over"
		}
		fail(w, http.StatusConflict, refusal)
		return
	}
	write(w, http.StatusOK, map[string]any{"host_id": body.HostID, "promotion": result.Promotion})
}

// promoteClusterMaster implements POST /api/v1/clusters/{id}/master/promote: one durable
// cluster-promote command, addressed to the candidate.
func (c *Controller) promoteClusterMaster(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster := r.PathValue("id")
	var body clusterPromoteAPIRequest
	if !decode(w, r, &body) {
		return
	}
	if !nameValid(cluster) || !nameValid(body.RequestID) || !nameValid(body.HostID) {
		fail(w, http.StatusBadRequest, "cluster, stable request_id and the promotion candidate host_id are required")
		return
	}
	fenced, err := normalisedFenceHostIDs(body.FenceHostIDs, clusterPromoteFenceHostsRequired)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	body.FenceHostIDs = fenced
	payload := clusterPromotePayload{ClusterID: cluster, clusterPromoteAPIRequest: body}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "cluster-promote", payload) {
		return
	}
	var clusterName string
	if err = tx.QueryRow("SELECT name FROM clusters WHERE id=?", cluster).Scan(&clusterName); err != nil {
		fail(w, http.StatusNotFound, "cluster not found")
		return
	}
	if !confirmedName(body.Confirmation, clusterName) {
		fail(w, http.StatusBadRequest, fmt.Sprintf("the confirmation must be the cluster name %q", clusterName))
		return
	}
	// Core's own sentence: the power-off confirmation is separate from the typed name
	// because it is a different statement, about hosts that are already powered off.
	if !body.FenceConfirmed {
		fail(w, http.StatusBadRequest, "a promotion needs the operator's confirmation that the hosts this cluster reports are powered off; power them off and confirm them")
		return
	}
	if status, candidateErr := c.clusterPromotionCandidate(tx, cluster, body.HostID, true); candidateErr != nil {
		fail(w, status, candidateErr.Error())
		return
	}
	if status, fenceErr := mirroredFenceHostsOfCluster(tx, user, cluster, fenced); fenceErr != nil {
		fail(w, status, fenceErr.Error())
		return
	}
	opID := random()
	cmd := protocol.Command{OperationID: opID, Kind: "cluster-promote", Cluster: &protocol.ClusterCommand{
		RequestID:      body.RequestID,
		Action:         "promote",
		MemberHostID:   body.HostID,
		FenceConfirmed: true,
		FenceHostIDs:   fenced,
	}}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, cluster, body.HostID, body.HostID, "cluster-promote:"+body.HostID+":"+opID, cmd, payload)
	if err != nil || c.audit(tx, user, requestCredential(r), "cluster.promote", cluster) != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the promotion request")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

// clusterPromoteFenceHostsRequired points the operator back at the one place the answer comes
// from. The set is Core's, not this Controller's, so a missing or malformed confirmation is
// never repaired here: it is refused, and the preflight is run again.
const clusterPromoteFenceHostsRequired = "confirm in fence_host_ids exactly the hosts the promotion preflight named in verdict.fence_host_ids, each listed once"

// normalisedFenceHostIDs sorts the operator's confirmed set and refuses an empty, blank or
// duplicated one. Sorting is the whole normalisation: the list is a set, so the replay
// record and the command are both built from the sorted copy and the same confirmation
// typed in another order is the same request rather than a second promotion.
func normalisedFenceHostIDs(hosts []string, refusal string) ([]string, error) {
	out := append([]string(nil), hosts...)
	slices.Sort(out)
	if len(out) == 0 {
		return nil, fmt.Errorf("%s", refusal)
	}
	for i, id := range out {
		if !nameValid(id) || i > 0 && id == out[i-1] {
			return nil, fmt.Errorf("%s", refusal)
		}
	}
	return out, nil
}

// mirroredFenceHostsOfCluster refuses a confirmed host this Controller mirrors in another
// cluster, which is the one thing the mirror can honestly contradict. A host it has never
// heard of is accepted: the mirror is not the cluster's record, a partitioned host may be
// known only to the cluster, and Core checks the whole set before it acts. A host in a
// cluster user cannot read is treated as unknown, so the refusal discloses nothing.
func mirroredFenceHostsOfCluster(tx *sql.Tx, user, cluster string, hosts []string) (int, error) {
	access, err := readAccountAccess(tx, user)
	if err != nil {
		return http.StatusInternalServerError, fmt.Errorf("account lookup failed")
	}
	for _, id := range hosts {
		var known, site string
		err := tx.QueryRow("SELECT h.cluster_id,c.site_id FROM hosts h JOIN clusters c ON c.id=h.cluster_id WHERE h.id=?", id).Scan(&known, &site)
		if err == sql.ErrNoRows || err == nil && !access.covers(site, known) {
			continue
		}
		if err != nil {
			return http.StatusInternalServerError, fmt.Errorf("host lookup failed")
		}
		if known != cluster {
			return http.StatusBadRequest, fmt.Errorf("host %s is not a host of this cluster; confirm only the hosts this cluster reports", id)
		}
	}
	return 0, nil
}

// clusterPromotionCandidate refuses only what the candidate's own reports already make certain.
// Everything about the old cluster master is left to Core, including whether it answers: the
// Controller's reachability of a host is not evidence about the cluster network.
func (c *Controller) clusterPromotionCandidate(tx *sql.Tx, cluster, host string, promoting bool) (int, error) {
	var master string
	if err := tx.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", cluster).Scan(&master); err != nil || master == "" {
		return http.StatusNotFound, fmt.Errorf("cluster not found")
	}
	var known string
	if err := tx.QueryRow("SELECT id FROM hosts WHERE id=? AND cluster_id=?", host, cluster).Scan(&known); err != nil {
		return http.StatusNotFound, fmt.Errorf("host not found")
	}
	if host == master {
		return http.StatusConflict, fmt.Errorf("this host is already the cluster master")
	}
	purpose := "answer a preflight"
	if promoting {
		purpose = "be promoted"
	}
	if err := c.managedHost(tx, cluster, host); err != nil {
		return http.StatusConflict, fmt.Errorf("the host chosen as the new master must be online and reporting to %s", purpose)
	}
	if !promoting {
		return 0, nil
	}
	// The membership consulted here is the candidate's own copy, not the master's: the
	// master is the host that is gone. Core re-proves all of it from the signed replica.
	inv, err := hostInventory(tx, host)
	if err != nil {
		return http.StatusInternalServerError, fmt.Errorf("inventory unavailable")
	}
	membership := reportedMembership(inv)
	if membership == nil {
		return http.StatusConflict, fmt.Errorf("the promotion candidate has not reported its cluster membership; it cannot be promoted yet")
	}
	if membership.MasterHostID == host {
		return http.StatusConflict, fmt.Errorf("this host is already the cluster master")
	}
	member := maintenanceMember(membership, host)
	if membership.ClusterID != cluster || member == nil || member.Status != "ready" {
		return http.StatusConflict, fmt.Errorf("only a ready member of this cluster can be promoted")
	}
	return 0, nil
}

// clusterPromotionView is a candidate's own reported promotion, with the host that reported it.
// The Controller records no candidate: it shows the fresh host of this cluster whose promotion
// report is newest, and keeps nothing.
type clusterPromotionView struct {
	HostID string `json:"host_id"`
	protocol.ClusterPromotionStatus
}

func reportedPromotion(hosts map[string]hostRow, cluster string) *clusterPromotionView {
	var out *clusterPromotionView
	for id, host := range hosts {
		if host.clusterID != cluster || host.connection != "fresh" || host.inventory.Managed == nil || host.inventory.Managed.Promotion == nil {
			continue
		}
		reported := *host.inventory.Managed.Promotion
		if out != nil && !reported.ObservedAt.After(out.ObservedAt) && !(reported.ObservedAt.Equal(out.ObservedAt) && id < out.HostID) {
			continue
		}
		out = &clusterPromotionView{HostID: id, ClusterPromotionStatus: reported}
	}
	return out
}

// memberRestricted is this host's own Core-enforced refusal to act on cluster authority. It is
// the member's own report, so it is shown whenever that host is reporting, whatever the cluster
// master is doing: a restricted old master is exactly a host reporting for itself in a cluster
// whose master has changed.
func memberRestricted(host hostRow) *protocol.ClusterRestrictedStatus {
	if host.id == "" || host.connection != "fresh" || host.inventory.Managed == nil {
		return nil
	}
	return host.inventory.Managed.Restricted
}
