// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A Controller-driven cluster join is two Core calls and no Controller state: the master mints
// a single-use invitation over one report round trip, and the joining host redeems it by
// itself under one durable command. Everything shown by the projections below is what the
// hosts reported; a fresh Controller rebuilds all of it from their next reports.
type clusterJoinPending struct {
	request    protocol.ClusterRequest
	result     chan protocol.ClusterResult
	dispatched bool
}
type clusterJoinBroker struct {
	mu      sync.Mutex
	pending map[string]clusterJoinPending
}

// clusterJoinWait must comfortably exceed a host heartbeat: Core answers a cluster request on its
// next report, not on the one that carried it. It is a variable only so tests can shorten it.
var clusterJoinWait = 45 * time.Second

// clusterJoinInvitationTTL matches the master's invitation lifetime. It bounds how long a
// dispatched command row may still carry the invitation before it is scrubbed.
const clusterJoinInvitationTTL = 15 * time.Minute

// clusterJoinInvitationSkew is how far ahead the Controller clock may be relative to the
// master when deciding whether an invitation answer is still collectable. Core remains
// authoritative for actual join-time expiry.
const clusterJoinInvitationSkew = 2 * time.Minute

// statusClientClosedRequest is the conventional code for "the client went away first". It
// never reaches that client; it keeps an abandoned request out of the success range.
const statusClientClosedRequest = 499

func (c *Controller) joinBroker() *clusterJoinBroker {
	c.clusterJoinOnce.Do(func() { c.clusterJoins.pending = map[string]clusterJoinPending{} })
	return &c.clusterJoins
}

// Core bounds the complete report response to 2 MiB, including the JSON newline.
const clusterReportResponseBytes = 2 << 20

func (c *Controller) takeClusterRequests(host string, response protocol.ReportResponse) []protocol.ClusterRequest {
	slots := 32 - len(response.ClusterRequests)
	if slots <= 0 {
		return nil
	}
	envelope, err := json.Marshal(response)
	if err != nil {
		return nil
	}
	remaining := clusterReportResponseBytes - len(envelope) - 1
	if len(response.ClusterRequests) == 0 {
		remaining -= len(`,"cluster_requests":[]`)
	}
	b := c.joinBroker()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []protocol.ClusterRequest
	for id, pending := range b.pending {
		if pending.request.HostID != host || pending.dispatched {
			continue
		}
		encoded, err := json.Marshal(pending.request)
		size := len(encoded)
		if len(out) > 0 || len(response.ClusterRequests) > 0 {
			size++
		}
		if err != nil || size > remaining {
			continue
		}
		remaining -= size
		out = append(out, pending.request)
		pending.dispatched = true
		b.pending[id] = pending
		if len(out) == slots {
			break
		}
	}
	return out
}

func (c *Controller) completeClusterResults(host string, results []protocol.ClusterResult) {
	b := c.joinBroker()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, result := range results {
		pending, ok := b.pending[result.RequestID]
		if !ok || result.HostID != host || result.HostID != pending.request.HostID || result.ClusterID != pending.request.ClusterID || !clusterResultValid(pending.request.Action, result) {
			continue
		}
		select {
		case pending.result <- result:
		default:
		}
		delete(b.pending, result.RequestID)
	}
}

// clusterResultValid bounds what a host may put into a brokered answer, for the action that was
// asked: a succeeded invitation must carry a usable invitation, a succeeded promotion
// preflight must carry a verdict for the host that was asked, a management controller probe
// carries a well-formed answer (a failed one may still say what answered), and a failed
// result carries nothing else. Nothing in an answer is ever stored, so this is the whole of the trust boundary.
func clusterResultValid(action string, v protocol.ClusterResult) bool {
	if (v.Status != "succeeded" && v.Status != "failed") || len(v.Error) > 4096 || v.ObservedAt.IsZero() {
		return false
	}
	if action == protocol.BackupCancelAction {
		only := protocol.ClusterResult{RequestID: v.RequestID, ClusterID: v.ClusterID, HostID: v.HostID, Status: v.Status, Error: v.Error, ObservedAt: v.ObservedAt}
		return v == only && (v.Status == "succeeded") == (v.Error == "")
	}
	if strings.HasPrefix(action, "backup-sign-in-") || v.BackupSignIn != nil {
		only := protocol.ClusterResult{RequestID: v.RequestID, ClusterID: v.ClusterID, HostID: v.HostID, Status: v.Status, Error: v.Error, ObservedAt: v.ObservedAt, BackupSignIn: v.BackupSignIn}
		return strings.HasPrefix(action, "backup-sign-in-") && v == only && (v.Status == "succeeded") == (v.BackupSignIn != nil)
	}
	if action == protocol.RestorePreviewAction || v.RestorePreview != nil {
		if action != protocol.RestorePreviewAction || v.Invitation != nil || v.Promotion != nil || v.StorageFiles != nil || v.CrossSite != nil || v.Evacuation != nil || v.VMMove != nil || v.RecoveryDiscovery != nil || v.RecoveryPreflight != nil || v.Apps != nil {
			return false
		}
		p := v.RestorePreview
		if v.Status == "failed" {
			return p == nil
		}
		return p != nil && p.VMID != "" && len(p.VMID) <= 128 && protocol.ValidResourceName(p.Name) && len(p.Adapters) <= 8 && (p.Mode == "original" || p.Mode == "copy" || p.Mode == "foreign" || p.Mode == "replace")
	}
	if action == protocol.ClusterRequestRecoveryDiscover || action == protocol.ClusterRequestRecoveryPreflight {
		return clusterRecoveryResultValid(action, v)
	}
	if strings.HasPrefix(action, "apps-") {
		return appsResultValid(action, v)
	}
	if action == "storage-files" {
		return v.Invitation == nil && v.Promotion == nil && ((v.Status == "succeeded" && v.StorageFiles != nil) || (v.Status == "failed" && v.StorageFiles == nil))
	}
	if action == protocol.ClusterVMMovePreviewAction {
		return v.Invitation == nil && v.Promotion == nil && v.StorageFiles == nil && v.CrossSite == nil && ((v.Status == "succeeded" && v.VMMove != nil) || (v.Status == "failed" && v.VMMove == nil))
	}
	if action == protocol.ClusterEvacuationPreviewAction {
		return v.Invitation == nil && v.Promotion == nil && v.StorageFiles == nil && v.CrossSite == nil && ((v.Status == "succeeded" && v.Evacuation != nil &&
			len(v.Evacuation.VMs) <= protocol.ClusterEvacuationMaxVMs && len(v.Evacuation.Guests) <= protocol.ClusterEvacuationMaxVMs) || (v.Status == "failed" && v.Evacuation == nil))
	}
	if strings.HasPrefix(action, "cross-site-") {
		if v.Invitation != nil || v.Promotion != nil || v.StorageFiles != nil {
			return false
		}
		return v.Status == "failed" && v.CrossSite == nil || v.Status == "succeeded" && v.CrossSite != nil && v.CrossSite.Valid(action) == nil
	}
	if v.Status == "failed" {
		return v.Invitation == nil && v.Promotion == nil
	}
	if action == "promotion-preflight" {
		return v.Invitation == nil && v.Promotion != nil && v.Promotion.CandidateHostID == v.HostID
	}
	if v.Promotion != nil {
		return false
	}
	if action == "storage-abandon-initialization" {
		return v.Invitation == nil
	}
	i := v.Invitation
	return i != nil && bareHTTPSOrigin(i.MasterURL) && i.ClusterCAPEM != "" && len(i.ClusterCAPEM) <= 16384 && i.Invitation != "" && len(i.Invitation) <= 8192 && clusterJoinInvitationCollectable(i.ExpiresAt)
}

func clusterJoinInvitationCollectable(expiresAt time.Time) bool {
	return !expiresAt.IsZero() && time.Until(expiresAt) > -clusterJoinInvitationSkew
}

// bareHTTPSOrigin accepts exactly "https://host[:port]", optionally with a single trailing
// "/": no other path, no query, fragment or userinfo. This is what the host-local API accepts
// (validHTTPSOrigin in internal/localcore/handoff.go), so the same string cannot be good
// enough for one end of the join and not the other.
func bareHTTPSOrigin(s string) bool { return normalizedHTTPSOrigin(s) != "" }

// normalizedHTTPSOrigin returns the canonical "https://host[:port]" form, or "" when s is not
// a bare origin. The Controller normalises before storing the replay payload and before
// forwarding, so "https://x:9444" and "https://x:9444/" are deliberately the *same* request
// for an exact retry: they address the same host, and a retry that only differs in a trailing
// slash is a retry, not a changed payload.
func normalizedHTTPSOrigin(s string) string {
	if s == "" || len(s) > 512 {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	origin := "https://" + u.Host
	if s != origin && s != origin+"/" {
		return ""
	}
	return origin
}

type clusterMemberAPIRequest struct {
	RequestID  string `json:"request_id"`
	HostID     string `json:"host_id"`
	PeerOrigin string `json:"peer_origin"`
	// MasterURL optionally overrides the address the joining host will dial the master on.
	// Left empty, the master works it out itself; once the master has recorded one, that
	// reported value wins.
	MasterURL string `json:"master_url,omitempty"`
}

// clusterJoinPayload is the replay record: the client request plus the cluster it addressed, so a
// retry of the same request_id against another cluster is a changed payload. It deliberately
// holds no invitation.
type clusterJoinPayload struct {
	ClusterID string `json:"cluster_id"`
	clusterMemberAPIRequest
}

// Expiry is Controller delivery metadata, not part of the Core command or replay payload.
type storedClusterJoinCommand struct {
	protocol.Command
	InvitationExpiresAt *time.Time `json:"invitation_expires_at,omitempty"`
}

func clusterJoinDeliveryDeadline(created time.Time, expires *time.Time) time.Time {
	deadline := created.Add(clusterJoinInvitationTTL)
	if expires != nil && !expires.IsZero() && expires.Add(clusterJoinInvitationSkew).Before(deadline) {
		deadline = expires.Add(clusterJoinInvitationSkew)
	}
	return deadline
}

func clusterJoinDeliveryExpired(created string, expires *time.Time) bool {
	at, err := time.Parse(time.RFC3339Nano, created)
	return err != nil || !time.Now().Before(clusterJoinDeliveryDeadline(at, expires))
}

// addClusterMember relays one join. The Controller validates only what it can see, asks the
// master for an invitation, and hands it to the joining host as a durable command; every
// refusal that matters is still Core's.
func (c *Controller) addClusterMember(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.scrubClusterJoinInvitations()
	cluster := r.PathValue("id")
	var body clusterMemberAPIRequest
	if !decode(w, r, &body) {
		return
	}
	if !nameValid(cluster) || !nameValid(body.RequestID) || !nameValid(body.HostID) || !bareHTTPSOrigin(body.PeerOrigin) || (body.MasterURL != "" && !bareHTTPSOrigin(body.MasterURL)) {
		fail(w, http.StatusBadRequest, "cluster, stable request_id, host_id and a bare https peer origin are required")
		return
	}
	body.PeerOrigin, body.MasterURL = normalizedHTTPSOrigin(body.PeerOrigin), normalizedHTTPSOrigin(body.MasterURL)
	payload := clusterJoinPayload{ClusterID: cluster, clusterMemberAPIRequest: body}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "cluster-join", payload) {
		return
	}
	master, masterURL, status, err := c.clusterJoinTargets(tx, cluster, body.HostID, body.MasterURL)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	var sourceCluster string
	if err = tx.QueryRow("SELECT cluster_id FROM active_cluster_hosts WHERE id=?", body.HostID).Scan(&sourceCluster); err != nil {
		fail(w, http.StatusConflict, "joining host is no longer active")
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	result, ok := c.relayClusterRequest(w, r, protocol.ClusterRequest{RequestID: random(), ClusterID: cluster, HostID: master, Action: "invite", MemberHostID: body.HostID, MasterURL: masterURL})
	if !ok {
		return
	}
	if result.Status != "succeeded" {
		// Core's own words when it has any; a terse master must still not become an empty
		// refusal an operator cannot read.
		refusal := result.Error
		if refusal == "" {
			refusal = "the cluster master refused to issue a join invitation"
		}
		fail(w, http.StatusConflict, refusal)
		return
	}
	c.commandClusterJoin(w, user, requestCredential(r), payload, master, masterURL, sourceCluster, *result.Invitation)
}

// clusterJoinTargets validates both ends of the join and returns the master and the URL the
// joining host will dial. The status is the code its error must be reported with.
func (c *Controller) clusterJoinTargets(tx *sql.Tx, cluster, host, requestedMaster string) (string, string, int, error) {
	var master, targetSite string
	if err := tx.QueryRow("SELECT master_host_id,site_id FROM clusters WHERE id=?", cluster).Scan(&master, &targetSite); err != nil || master == "" {
		return "", "", http.StatusNotFound, fmt.Errorf("cluster not found")
	}
	var joiningCluster, joiningSite string
	if err := tx.QueryRow("SELECT h.cluster_id,p.site_id FROM hosts h JOIN clusters p ON p.id=h.cluster_id WHERE h.id=?", host).Scan(&joiningCluster, &joiningSite); err != nil {
		return "", "", http.StatusNotFound, fmt.Errorf("host not found")
	}
	if joiningSite != targetSite {
		return "", "", http.StatusConflict, fmt.Errorf("the joining host must belong to the same site as the target cluster")
	}
	if host == master || joiningCluster == cluster {
		return "", "", http.StatusConflict, fmt.Errorf("this host already belongs to the selected cluster")
	}
	if err := c.managedHost(tx, cluster, master); err != nil {
		return "", "", http.StatusConflict, fmt.Errorf("the cluster master must be online and reporting before a host can join")
	}
	if err := c.managedHost(tx, joiningCluster, host); err != nil {
		return "", "", http.StatusConflict, fmt.Errorf("the joining host must be online and reporting")
	}
	// Only a master whose other membership rows are all ejected may join; Core refuses the rest again.
	masterInventory, err := hostInventory(tx, master)
	if err != nil {
		return "", "", http.StatusInternalServerError, fmt.Errorf("inventory unavailable")
	}
	joining, err := hostInventory(tx, host)
	if err != nil {
		return "", "", http.StatusInternalServerError, fmt.Errorf("inventory unavailable")
	}
	if reason := joinCandidateRefusal(tx, host, joiningCluster, joining); reason != "" {
		return "", "", http.StatusConflict, fmt.Errorf("%s", reason)
	}
	if membership := reportedMembership(masterInventory); membership != nil {
		for _, member := range membership.Members {
			if member.HostID == host && member.Status != "ejected" {
				return "", "", http.StatusConflict, fmt.Errorf("this host already belongs to the selected cluster")
			}
			if member.HostID == master && member.PeerOrigin != "" {
				requestedMaster = member.PeerOrigin
			}
		}
	}
	// With neither a recorded nor a supplied origin, the empty master_url asks the master to
	// work out its own peer address.
	// A reported peer_origin is canonicalised the same way the operator's master_url is.
	// Anything else a host reports is passed through unchanged for Core to refuse.
	if normalized := normalizedHTTPSOrigin(requestedMaster); normalized != "" {
		requestedMaster = normalized
	}
	return master, requestedMaster, 0, nil
}

// relayClusterRequest holds one report round trip. Nothing it carries is written or logged.
func (c *Controller) relayClusterRequest(w http.ResponseWriter, r *http.Request, request protocol.ClusterRequest) (protocol.ClusterResult, bool) {
	b := c.joinBroker()
	result := make(chan protocol.ClusterResult, 1)
	b.mu.Lock()
	if _, exists := b.pending[request.RequestID]; exists {
		b.mu.Unlock()
		fail(w, http.StatusConflict, "cluster request is already active")
		return protocol.ClusterResult{}, false
	}
	b.pending[request.RequestID] = clusterJoinPending{request: request, result: result}
	b.mu.Unlock()
	c.wakes.notify(request.HostID)
	defer func() {
		b.mu.Lock()
		delete(b.pending, request.RequestID)
		b.mu.Unlock()
	}()
	wait := clusterJoinWait
	select {
	case found := <-result:
		return found, true
	case <-r.Context().Done():
		// Nobody is left to read this, but writing nothing makes net/http emit a bare 200,
		// which is the one answer an abandoned join must never produce. The deferred delete
		// above releases the broker entry, so an exact retry with the same request_id is
		// accepted rather than refused as already active.
		fail(w, statusClientClosedRequest, clusterRequestAbandoned(request.Action))
		return protocol.ClusterResult{}, false
	case <-time.After(wait):
		write(w, http.StatusGatewayTimeout, protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", Error: clusterRequestDeadline(request.Action), ObservedAt: time.Now().UTC()})
		return protocol.ClusterResult{}, false
	}
}

type clusterRequestCopy struct {
	abandoned, deadline string
}

var clusterRequestCopyByAction = map[string]clusterRequestCopy{
	"promotion-preflight": {
		abandoned: "the client disconnected before the promotion candidate answered; retry",
		deadline:  "the host chosen as the new master did not answer in time; try again",
	},
	"storage-abandon-initialization": {
		abandoned: "the client disconnected before Core answered the initialization abandon; retry with the same request_id",
		deadline:  "Nex Core did not answer the request to abandon the setup in time; send the same request again",
	},
	"storage-files": {
		abandoned: "the client disconnected before Core answered; the file operation outcome is unknown",
		deadline:  "Nex Core did not answer in time, so the outcome of the file change is unknown; check the repository before acting again",
	},
	protocol.ClusterEvacuationPreviewAction: {
		abandoned: "the client disconnected before the cluster master answered the evacuation plan; retry",
		deadline:  "the cluster master did not answer the evacuation plan in time; try again",
	},
	protocol.CrossSiteActionSourcePreflight: {
		abandoned: "the client disconnected before the source cluster master answered the preflight; retry",
		deadline:  "the source cluster master did not answer the move check in time; try again",
	},
	protocol.CrossSiteActionDestinationPreflight: {
		abandoned: "the client disconnected before the destination cluster master answered the preflight; retry",
		deadline:  "the destination cluster master did not answer the move check in time; try again",
	},
	protocol.CrossSiteActionAccept: {
		abandoned: "the client disconnected before the destination cluster master answered; retry with the same request_id",
		deadline:  "the destination cluster master did not answer in time; send the same request again",
	},
	protocol.RestorePreviewAction: {
		abandoned: "The client disconnected before the host answered. Preview the restore again.",
		deadline:  "The host did not answer in time. Preview the restore again.",
	},
	protocol.BackupCancelAction: {
		abandoned: "The client disconnected before the host answered. Check the backup run before retrying.",
		deadline:  "The host did not answer in time. Check the backup run before retrying.",
	},
	protocol.BackupSignInStartAction: {
		abandoned: "The client disconnected before the cluster master answered. Send the same request again.",
		deadline:  "The cluster master did not answer in time. Try again.",
	},
	protocol.BackupSignInCompleteAction: {
		abandoned: "The client disconnected before the cluster master answered. Check the sign-in's status.",
		deadline:  "The cluster master did not answer in time. Check the sign-in's status.",
	},
	protocol.BackupSignInCancelAction: {
		abandoned: "The client disconnected before the cluster master answered. Check the sign-in's status.",
		deadline:  "The cluster master did not answer in time. Check the sign-in's status.",
	},
	protocol.ClusterVMMovePreviewAction: {
		abandoned: "the client disconnected before the cluster master answered the move preview; retry",
		deadline:  "the cluster master did not answer the move preview in time; try again",
	},
}

func clusterRequestAbandoned(action string) string {
	if copy, ok := clusterRequestCopyByAction[action]; ok {
		return copy.abandoned
	}
	return "the client disconnected before the cluster master answered; retry with the same request_id"
}

func clusterRequestDeadline(action string) string {
	if copy, ok := clusterRequestCopyByAction[action]; ok {
		return copy.deadline
	}
	return "the cluster master did not send a join invitation in time; send the same request again"
}

// commandClusterJoin journals the one durable command. The stored replay payload is the client
// request; the invitation rides only in the command that is delivered to the joining host.
func (c *Controller) commandClusterJoin(w http.ResponseWriter, user, credential string, payload clusterJoinPayload, invitedMaster, invitedURL, invitedSource string, invitation protocol.ClusterJoinInvitation) {
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, payload.RequestID, "cluster-join", payload) {
		return
	}
	master, masterURL, status, err := c.clusterJoinTargets(tx, payload.ClusterID, payload.HostID, payload.MasterURL)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	if master != invitedMaster || (masterURL != "" && masterURL != invitedURL && normalizedHTTPSOrigin(masterURL) != normalizedHTTPSOrigin(invitation.MasterURL)) {
		fail(w, http.StatusConflict, "the cluster master changed while issuing the invitation; retry the join")
		return
	}
	var sourceCluster string
	if err = tx.QueryRow("SELECT cluster_id FROM active_cluster_hosts WHERE id=?", payload.HostID).Scan(&sourceCluster); err != nil {
		fail(w, http.StatusConflict, "joining host is no longer active")
		return
	}
	if sourceCluster != invitedSource {
		fail(w, http.StatusConflict, "the joining host's source cluster changed while issuing the invitation; retry the join")
		return
	}
	id, opID := random(), random()
	cmd := protocol.Command{OperationID: opID, Kind: "cluster-join", Cluster: &protocol.ClusterCommand{RequestID: payload.RequestID, Action: "join", MemberHostID: payload.HostID, MasterURL: invitation.MasterURL, ClusterCAPEM: invitation.ClusterCAPEM, Invitation: invitation.Invitation, PeerOrigin: payload.PeerOrigin}}
	// The command targets the joining host's current cluster; its replay payload retains
	// the destination. Returning in a different standalone cluster cannot revive it.
	op, err := c.saveResource(tx, user, credential, payload.RequestID, sourceCluster, payload.HostID, payload.HostID, id, cmd, payload)
	if err == nil {
		var stored []byte
		stored, err = json.Marshal(storedClusterJoinCommand{Command: cmd, InvitationExpiresAt: &invitation.ExpiresAt})
		if err == nil {
			_, err = tx.Exec("UPDATE managed_resources SET command=? WHERE operation_id=?", string(stored), opID)
		}
	}
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the join request")
		return
	}
	// Keep the exact credential for safe redelivery until Core reports an outcome or
	// the invitation expires; writing a response does not prove the host received it.
	time.AfterFunc(max(0, time.Until(clusterJoinDeliveryDeadline(op.CreatedAt, &invitation.ExpiresAt))), c.scrubClusterJoinInvitations)
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

// clusterJoinInvitationExpired is what an operator is told about a join whose invitation ran out
// before the joining host ever collected the command: the credential is gone, so the command
// cannot be delivered and the join has to be started again.
const clusterJoinInvitationExpired = "the join invitation expired before the host collected it; start the join again"

// clusterJoinScrubInterval is how often the health tick sweeps for invitations left at rest. It
// is a sweep, not the lifetime: the TTL above is what decides whether a row is scrubbed.
const clusterJoinScrubInterval = time.Minute

// scrubClusterJoinInvitations removes credentials once Core reports an outcome, or once
// their bounded delivery window ends. A dispatched response may have been lost, so a
// dispatched operation remains uncertain even after its invitation is scrubbed.
func (c *Controller) scrubClusterJoinInvitations() {
	c.scrubControllerHandoverTokens()
	c.scrubCrossSiteTokens()
	c.scrubAppAnswers()
	rows, err := c.db.Query("SELECT r.operation_id,r.command,o.status,o.created_at FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='cluster-join'")
	if err != nil {
		return
	}
	scrub, expired := map[string]string{}, []string{}
	for rows.Next() {
		var opID, raw, status, created string
		if rows.Scan(&opID, &raw, &status, &created) != nil {
			break
		}
		var cmd storedClusterJoinCommand
		if json.Unmarshal([]byte(raw), &cmd) != nil || cmd.Cluster == nil || (cmd.Cluster.Invitation == "" && cmd.Cluster.ClusterCAPEM == "") {
			continue
		}
		if (status == "queued" || status == "dispatched") && !clusterJoinDeliveryExpired(created, cmd.InvitationExpiresAt) {
			continue
		}
		if status == "queued" {
			// Never collected, and now uncollectable: a command with no invitation would be
			// redelivered on every report and refused by the host, so it stops being one.
			expired = append(expired, opID)
		}
		cmd.Cluster.Invitation, cmd.Cluster.ClusterCAPEM = "", ""
		if b, marshalErr := json.Marshal(cmd); marshalErr == nil {
			scrub[opID] = string(b)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return
	}
	for opID, command := range scrub {
		c.db.Exec("UPDATE managed_resources SET command=? WHERE operation_id=?", command, opID)
	}
	for _, opID := range expired {
		c.db.Exec("UPDATE operations SET status='failed',error=?,updated_at=? WHERE id=? AND status='queued'", clusterJoinInvitationExpired, stamp(), opID)
	}
	c.truncateWAL()
}

const clusterJoinFenceRetryInterval = time.Minute

// An expired response may have been lost, or its command may already be queued on Core.
// Ask that host to durably fence only an unstarted command; lack of an answer is not proof.
func expiredClusterJoinRequests(tx *sql.Tx, host string) ([]protocol.ClusterRequest, error) {
	rows, err := tx.Query("SELECT o.id,r.cluster_id,o.created_at,o.updated_at,r.command FROM managed_resources r JOIN operations o ON o.id=r.operation_id AND o.host_id=r.host_id AND o.kind=r.kind JOIN hosts h ON h.id=r.host_id AND h.cluster_id=r.cluster_id WHERE r.kind='cluster-join' AND o.status='dispatched' AND h.id=? AND h.revoked=0 ORDER BY o.rowid", host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var requests []protocol.ClusterRequest
	for rows.Next() {
		var id, cluster, created, updated, raw string
		if err = rows.Scan(&id, &cluster, &created, &updated, &raw); err != nil {
			return nil, err
		}
		var cmd storedClusterJoinCommand
		if json.Unmarshal([]byte(raw), &cmd) != nil {
			continue
		}
		lastAttempt, updateErr := time.Parse(time.RFC3339Nano, updated)
		if clusterJoinDeliveryExpired(created, cmd.InvitationExpiresAt) && (updateErr != nil || time.Since(lastAttempt) >= clusterJoinFenceRetryInterval) {
			requests = append(requests, protocol.ClusterRequest{RequestID: id, ClusterID: cluster, HostID: host, Action: "join-abandon"})
		}
	}
	return requests, rows.Err()
}

// Only the addressed Core's successful durable fence settles an expired dispatched join.
func (c *Controller) settleExpiredClusterJoins(tx *sql.Tx, host string, results []protocol.ClusterResult) error {
	for _, result := range results {
		if result.HostID != host || result.RequestID == "" || result.ClusterID == "" || result.Status != "succeeded" || result.Error != "" || result.ObservedAt.IsZero() || result.Invitation != nil || result.Promotion != nil || result.StorageFiles != nil {
			continue
		}
		var created, raw string
		err := tx.QueryRow("SELECT o.created_at,r.command FROM managed_resources r JOIN operations o ON o.id=r.operation_id AND o.host_id=r.host_id AND o.kind=r.kind JOIN hosts h ON h.id=r.host_id AND h.cluster_id=r.cluster_id WHERE r.kind='cluster-join' AND o.status='dispatched' AND h.revoked=0 AND r.host_id=? AND r.cluster_id=? AND o.id=?", host, result.ClusterID, result.RequestID).Scan(&created, &raw)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return err
		}
		var cmd storedClusterJoinCommand
		if json.Unmarshal([]byte(raw), &cmd) != nil || !clusterJoinDeliveryExpired(created, cmd.InvitationExpiresAt) {
			continue
		}
		updated, err := tx.Exec("UPDATE operations SET status='failed',error=?,updated_at=? WHERE id=? AND host_id=? AND kind='cluster-join' AND status='dispatched'", "the host confirmed the expired join never started", stamp(), result.RequestID, host)
		if err != nil {
			return err
		}
		count, err := updated.RowsAffected()
		if err != nil {
			return err
		}
		if count == 1 {
			if err = c.audit(tx, "host:"+host, "", "operation.failed", result.RequestID); err != nil {
				return err
			}
		}
	}
	return nil
}

func reportedMembership(inv protocol.Inventory) *protocol.ClusterMembership {
	if inv.Managed == nil {
		return nil
	}
	return inv.Managed.Membership
}

// joinCandidateRefusal returns Core's own precheck reasons as far as the Controller can see
// them from reported inventory, so the operator is not told to wait for a refusal.
func joinCandidateRefusal(tx *sql.Tx, host, cluster string, inv protocol.Inventory) string {
	if membership := reportedMembership(inv); membership != nil {
		if refusal := reportedMembershipRefusal(tx, host, membership); refusal != "" {
			return refusal
		}
		if inv.Managed.Transfer != nil && inv.Managed.Transfer.Stage != "done" && inv.Managed.Transfer.Stage != "aborted" && membership.ClusterID != "" {
			return "an eject from this host's cluster is still finishing; wait for it to complete, then retry the join"
		}
	}
	var peers int
	if tx.QueryRow("SELECT count(*) FROM active_cluster_hosts WHERE cluster_id=? AND id<>?", cluster, host).Scan(&peers) == nil && peers > 0 {
		return "only the master of its own single-host cluster can join another cluster"
	}
	// Managed VMs and registrations are mirrored into managed_resources, not retained in the
	// stored inventory, so the candidate's own reported journal is read from there.
	var vms int
	if tx.QueryRow("SELECT count(*) FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='vm-create' AND r.host_id=? AND o.status!='failed' AND r.id NOT LIKE 'failed-vm-create:%'", host).Scan(&vms) == nil && vms > 0 {
		return "joining a cluster with managed VMs is not supported; migrate or remove workloads first"
	}
	rows, err := tx.Query("SELECT r.command FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='storage-register' AND r.host_id=? AND o.status!='failed'", host)
	if err != nil {
		return ""
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		var cmd protocol.Command
		if rows.Scan(&raw) != nil || json.Unmarshal([]byte(raw), &cmd) != nil || cmd.Storage == nil {
			continue
		}
		// The same predicate Core's own precheck applies, so the preview and the host cannot
		// disagree. A detached repository has no mirror row left here and no live projection
		// there, which is the same answer from both sides by construction.
		if protocol.StorageBlocksClusterJoin(*cmd.Storage) {
			return "joining a cluster with existing remote storage is not supported; detach it first"
		}
	}
	if rows.Err() != nil {
		return "this host's storage registrations could not be read; try again"
	}
	return ""
}

// reportedMembershipRefusal applies the join eligibility rule to the host's own reported
// membership: only the master of a cluster whose other rows are all ejected may join another
// cluster. Ejected rows are kept by Core as history and are not members. Whether an eject is
// still running on the host is decided by Core's own transfer record, reported alongside.
func reportedMembershipRefusal(tx *sql.Tx, host string, membership *protocol.ClusterMembership) string {
	if membership.ClusterID == "" {
		return ""
	}
	// Name the cluster the host's own Core records and say how it can leave it: a member of a
	// cluster whose master is gone otherwise has no visible way forward from this dialog.
	name := membership.ClusterID
	_ = tx.QueryRow("SELECT name FROM clusters WHERE id=?", membership.ClusterID).Scan(&name)
	if membership.MasterHostID != host {
		master := membership.MasterHostID
		for _, member := range membership.Members {
			if member.HostID == master && member.Hostname != "" {
				master = member.Hostname
			}
		}
		return fmt.Sprintf("it is a member of cluster %q, whose master is %s; only the master of its own single-host cluster can join another cluster, so eject it from %q first, or, if that cluster's master is gone, promote a surviving member there first", name, master, name)
	}
	others := 0
	for _, member := range membership.Members {
		if member.HostID != host && member.Status != "ejected" {
			others++
		}
	}
	if others > 0 {
		return fmt.Sprintf("it is the master of cluster %q, which still has %d other member(s); only the master of its own single-host cluster can join another cluster, so eject the other members from %q first", name, others, name)
	}
	return ""
}

// connection mirrors the freshness the hosts view reports, for one host.
func (c *Controller) connection(host string, seen sql.NullString, revoked bool) string {
	if revoked {
		return "revoked"
	}
	c.mu.Lock()
	at, ok := c.seen[host]
	c.mu.Unlock()
	if ok && time.Since(at) <= c.cfg.StaleAfter {
		return "fresh"
	}
	if seen.Valid {
		return "stale"
	}
	return "unknown"
}

// hostSeenAt renders a hosts.last_seen stamp as RFC3339, or "" when the host has never
// reported. The column is written with RFC3339Nano (stamp()); the projection publishes
// seconds, as every other timestamp in this view does.
func hostSeenAt(seen string) string {
	at, err := time.Parse(time.RFC3339Nano, seen)
	if err != nil {
		return ""
	}
	return maintenanceSince(at)
}

type clusterMemberCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type clusterMemberAccessCounts struct {
	Healthy int `json:"healthy"`
	Pending int `json:"pending"`
	Failed  int `json:"failed"`
	Stale   int `json:"stale"`
}
type clusterMemberFailure struct {
	Kind  string `json:"kind"`
	ID    string `json:"id"`
	Name  string `json:"name"`
	Error string `json:"error"`
}
type clusterMemberView struct {
	HostID     string                      `json:"host_id"`
	Name       string                      `json:"name"`
	Role       string                      `json:"role"`
	Status     string                      `json:"status"`
	Error      string                      `json:"error"`
	PeerOrigin string                      `json:"peer_origin"`
	JoinedAt   string                      `json:"joined_at"`
	Connection string                      `json:"connection"`
	Checks     []clusterMemberCheck        `json:"checks"`
	Access     clusterMemberAccessCounts   `json:"access"`
	Failures   []clusterMemberFailure      `json:"failures"`
	Join       *protocol.ClusterJoinStatus `json:"join"`
	// Replica is nil on the master's row: the master holds the authority, not a copy of
	// it. Every field in it is a host report, mirrored for display and stored nowhere.
	Replica *clusterMemberReplica `json:"replica"`
	// Maintenance is the master's durable drain flag. It is nil, not false, whenever the
	// master is not fresh: an unreported flag is unknown, never "not drained".
	Maintenance      *bool               `json:"maintenance"`
	MaintenanceSince string              `json:"maintenance_since"`
	Power            *protocol.HostPower `json:"power"`
	Guests           clusterMemberGuests `json:"guests"`
	LastMaintenance  *memberOperation    `json:"last_maintenance"`
	// Evacuation is the master's report of the VMs it moved off this host and still owes back or is
	// still moving. It is nil when there are none, and whenever the master is not fresh.
	Evacuation     *protocol.ClusterEvacuation `json:"evacuation"`
	LastEvacuation *memberOperation            `json:"last_evacuation"`
	// ControllerLink is connected, converging, manual or "" (see controllerLink).
	ControllerLink string `json:"controller_link"`
	// Transfer is this host's own report of the master change or eject it is part of. It
	// is nil whenever the host is not reporting now: a stage observed an hour ago is not
	// this host's present stage.
	Transfer *protocol.ClusterTransferStatus `json:"transfer"`
	// Watchdog is this host's own report of its watchdog device, mirrored verbatim from the
	// master's membership record; it decides whether the cluster can use storage leases. It is
	// master-derived, so it is nil while the master is not fresh.
	Watchdog *protocol.ClusterHostWatchdog `json:"watchdog"`
	// Restricted is this host's own Core-enforced refusal to act on cluster authority. It is
	// the host's own report, so it is shown whenever that host is reporting, whatever the
	// cluster master is doing.
	Restricted *protocol.ClusterRestrictedStatus `json:"restricted"`
}
type clusterMembersView struct {
	ClusterID        string `json:"cluster_id"`
	ClusterName      string `json:"cluster_name"`
	MasterHostID     string `json:"master_host_id"`
	MasterConnection string `json:"master_connection"`
	// MasterSeenAt is when the master host last reported to this Controller (RFC3339),
	// so a stale-master banner can say since when. It is the mirror's own record of a
	// host report, never a cluster fact, and it is "" when the master has never reported.
	MasterSeenAt  string `json:"master_seen_at"`
	Generation    uint64 `json:"generation"`
	Authoritative bool   `json:"authoritative"`
	// Authority is the master's own reported authority generation and digest: the only
	// absolute number in the cluster, and what a member's replica generation is compared
	// against. Nil when the master is not fresh or does not report one.
	Authority *protocol.ClusterAuthorityRecord `json:"authority"`
	// Transfer is the master's own report of a transfer in progress; each participant's
	// own view is on its member row.
	Transfer *protocol.ClusterTransferStatus `json:"transfer"`
	// LastTransfer is the newest cluster-transfer command this Controller relayed for the
	// cluster, so an asynchronous Core refusal is visible where the operator acted.
	LastTransfer *clusterTransferOperation `json:"last_transfer"`
	// MasterConflict names hosts that claim this cluster's mastery without newer evidence
	// than the recorded master. Normally empty; never acted on, only shown.
	MasterConflict []string `json:"master_conflict"`
	// Promotion is a candidate's own reported operator-confirmed promotion. Like every other
	// member-owned report it survives a stale master, which is the only time it matters.
	Promotion *clusterPromotionView `json:"promotion"`
	// LastPromotion is the newest cluster-promote command this Controller relayed for the
	// cluster, so an asynchronous Core refusal is visible where the operator acted.
	LastPromotion *clusterTransferOperation `json:"last_promotion"`
	Members       []clusterMemberView       `json:"members"`
}

// clusterMemberReplica pairs the member's own report of what it holds with the master's report
// of what it last acknowledged. Both numbers are shown because a single word cannot say
// which side is stale. The Controller computes nothing else and persists none of it.
type clusterMemberReplica struct {
	Generation             uint64 `json:"generation"`
	Digest                 string `json:"digest"`
	Verified               bool   `json:"verified"`
	ReceivedAt             string `json:"received_at"`
	AcknowledgedGeneration uint64 `json:"acknowledged_generation"`
	AcknowledgedAt         string `json:"acknowledged_at"`
	Error                  string `json:"error"`
	State                  string `json:"state"`
}

// clusterConvergeChecks is the fixed order every member row reports its checks in. A check the
// host does not report is projected as "unknown", never omitted, so the column cannot
// silently lose a row. Append only: the order is part of the client contract.
var clusterConvergeChecks = []string{"cluster-storage-reconciliation", "cluster-network-reconciliation", "cluster-authority-replica", "cluster-restricted", "cluster-promotion", "cluster-authority-transfer", "cluster-vm-cpu"}

// clusterMembers projects the master's reported membership. It stores nothing: when the master
// is not fresh the response says so and every master-derived field is unknown.
func (c *Controller) clusterMembers(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.scrubClusterJoinInvitations()
	cluster := r.PathValue("id")
	if !nameValid(cluster) {
		fail(w, http.StatusBadRequest, "cluster required")
		return
	}
	tx, err := c.readDB.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	out := clusterMembersView{ClusterID: cluster, Members: []clusterMemberView{}, MasterConflict: []string{}}
	if err = tx.QueryRow("SELECT name,master_host_id FROM clusters WHERE id=?", cluster).Scan(&out.ClusterName, &out.MasterHostID); err != nil {
		fail(w, http.StatusNotFound, "cluster not found")
		return
	}
	hosts, err := c.clusterHosts(tx)
	if err != nil {
		fail(w, http.StatusInternalServerError, "host lookup failed")
		return
	}
	resources, err := clusterResources(tx, cluster, false)
	if err != nil {
		fail(w, http.StatusInternalServerError, "resource lookup failed")
		return
	}
	maintenance, err := lastMaintenanceOperations(tx, cluster)
	if err != nil {
		fail(w, http.StatusInternalServerError, "operation lookup failed")
		return
	}
	evacuations, err := lastEvacuationOperations(tx, cluster)
	if err != nil {
		fail(w, http.StatusInternalServerError, "operation lookup failed")
		return
	}
	handover, err := lastControllerHandover(tx, cluster)
	if err != nil {
		fail(w, http.StatusInternalServerError, "operation lookup failed")
		return
	}
	master := hosts[out.MasterHostID]
	out.MasterConnection = "unknown"
	if master.id != "" {
		out.MasterConnection, out.MasterSeenAt = master.connection, hostSeenAt(master.seen)
	}
	out.Authoritative = out.MasterConnection == "fresh"
	if out.Authoritative && master.inventory.Managed != nil {
		out.Authority, out.Transfer = master.inventory.Managed.Authority, master.inventory.Managed.Transfer
	}
	if out.LastTransfer, err = lastClusterTransferOperation(tx, cluster); err != nil {
		fail(w, http.StatusInternalServerError, "operation lookup failed")
		return
	}
	if out.LastPromotion, err = lastClusterPromotionOperation(tx, cluster); err != nil {
		fail(w, http.StatusInternalServerError, "operation lookup failed")
		return
	}
	// A promotion is reported by the candidate, not by the master: it is the master that
	// is gone. Nothing about it is recorded here.
	out.Promotion = reportedPromotion(hosts, cluster)
	membership := reportedMembership(master.inventory)
	retained, lookupErr := clusterMembershipProjection(tx, cluster)
	if lookupErr != nil {
		fail(w, http.StatusInternalServerError, "membership lookup failed")
		return
	}
	if retained != nil && (membership == nil || membership.ClusterID != cluster || membership.MasterHostID != out.MasterHostID || membership.Generation < retained.Generation) {
		membership = retained
		out.Authoritative = false
		out.Authority, out.Transfer = nil, nil
	}
	if membership == nil && master.id == "" {
		// The recorded master never enrolled here, so the cluster is shown as its enrolled
		// hosts last reported it. Nothing in it is authoritative.
		if membership, err = clusterRecordNaming(tx, cluster, out.MasterHostID); err != nil {
			fail(w, http.StatusInternalServerError, "membership lookup failed")
			return
		}
	}
	members := []protocol.ClusterMember{}
	if membership != nil {
		out.Generation, members = membership.Generation, membership.Members
	} else if master.id != "" {
		members = []protocol.ClusterMember{{HostID: master.id, Status: "unknown"}}
	}
	out.MasterConflict = masterClaimants(hosts, cluster, out.MasterHostID, out.Generation)
	// The master's own authority generation is the absolute reference a member's replica
	// generation is measured against. Without it the ladder falls back to comparing
	// members with each other, exactly as it did before the master reported one.
	authority := uint64(0)
	if out.Authority != nil {
		authority = out.Authority.Generation
	}
	// A fresh peer acknowledged at a higher generation also proves this member is behind.
	replicaPeak := uint64(0)
	if out.Authoritative {
		for _, member := range members {
			if member.HostID != out.MasterHostID && hosts[member.HostID].connection == "fresh" && member.ReplicaGeneration > replicaPeak {
				replicaPeak = member.ReplicaGeneration
			}
		}
	}
	for _, member := range members {
		if member.Status == "ejected" {
			continue
		}
		host := hosts[member.HostID]
		view := clusterMemberView{HostID: member.HostID, Name: member.HostID, Role: "member", Status: "unknown", Connection: "unknown", Checks: []clusterMemberCheck{}, Failures: []clusterMemberFailure{}}
		if member.Hostname != "" {
			view.Name = member.Hostname
		}
		if member.HostID == out.MasterHostID {
			view.Role = "master"
		}
		if host.id != "" {
			view.Name, view.Connection = host.hostname, host.connection
			if host.inventory.Managed != nil {
				view.Join = host.inventory.Managed.Join
			}
		}
		// peer_origin and the join time are part of the master's durable membership record,
		// not observations of it, and a quiet master does not make them untrue. Everything
		// observational stays unknown.
		view.PeerOrigin, view.JoinedAt = member.PeerOrigin, maintenanceSince(member.ObservedAt)
		view.Guests = memberGuests(host)
		if host.connection != "revoked" { // a revoked member is not converging; its connection already says so
			view.ControllerLink = controllerLink(host.connection == "fresh", member.HostID, handover)
		}
		if last, ok := maintenance[member.HostID]; ok {
			found := last
			view.LastMaintenance = &found
		}
		if last, ok := evacuations[member.HostID]; ok {
			found := last
			view.LastEvacuation = &found
		}
		// A host's own reports are its own: the freshness that decides them is that host's,
		// not the master's. Choosing a promotion candidate means reading each surviving
		// member's own replica, checks and restriction while the master is gone, so these
		// are deliberately outside the authoritative gate below. Everything the master
		// observes about a member stays unknown without a fresh master.
		view.Restricted = memberRestricted(host)
		if host.connection == "fresh" {
			view.Checks = memberChecks(host.inventory)
		}
		if out.Authoritative {
			drained := member.Maintenance
			view.Maintenance, view.MaintenanceSince = &drained, maintenanceSince(member.MaintenanceSince)
			view.Power = member.Power
			view.Evacuation = reportedEvacuation(master, member.HostID)
			view.Status, view.Error = member.Status, member.Error
			view.Watchdog = member.Watchdog
			// Counts cover members only: the master owns these resources. A shared network's row
			// about the master itself is shown with the network.
			if view.Role == "member" {
				view.Access, view.Failures = memberAccess(resources, member.HostID, c.cfg.StaleAfter)
			}
		}
		// Each host's own reported NICs decide whether it can carry the uplink the
		// master maps it to, so the projection reports that per host, whatever the master says.
		// Failure rows are observations, so like every other one they are withheld while
		// the master is not fresh: the resources they are about are the master's mirror.
		if out.Authoritative {
			view.Failures = append(view.Failures, uplinkFailures(resources, host, out.MasterHostID, view.Failures)...)
		}
		if view.Role == "member" {
			view.Replica = memberReplica(out.Authoritative, host, member, replicaPeak, authority)
		}
		view.Transfer = memberTransfer(host)
		out.Members = append(out.Members, view)
	}
	write(w, http.StatusOK, out)
}

func memberChecks(inv protocol.Inventory) []clusterMemberCheck {
	out := []clusterMemberCheck{}
	for _, name := range clusterConvergeChecks {
		check := clusterMemberCheck{Name: name, Status: "unknown"}
		for _, reported := range inv.Checks {
			if reported.Name != name {
				continue
			}
			check.Detail = reported.Error
			// degraded is cluster-vm-cpu's: running VMs wait for a power off and on to fit every host.
			if reported.Status == "healthy" || reported.Status == "failed" || reported.Status == "degraded" {
				check.Status = reported.Status
			}
		}
		out = append(out, check)
	}
	return out
}

// memberReplica projects the member's held replica and the master's acknowledgement.
// A fresh member can still report a refusal or unverified copy without a fresh master;
// current/behind requires both reports. These observations are not persisted here.
func memberReplica(authoritative bool, host hostRow, member protocol.ClusterMember, peak, authority uint64) *clusterMemberReplica {
	out := clusterMemberReplica{State: "unknown"}
	memberFresh := host.id != "" && host.connection == "fresh"
	// What this member says it holds is its own fresh report, and it is the evidence an
	// operator needs most when the master is gone: a promotion candidate must hold a
	// verified replica. The master's observation of the same replica is separate, and
	// stays unknown without a fresh master.
	if memberFresh && host.inventory.Managed != nil && host.inventory.Managed.Replica != nil {
		reported := host.inventory.Managed.Replica
		out.Generation, out.Digest, out.Verified, out.ReceivedAt, out.Error = reported.Generation, reported.Digest, reported.Verified, maintenanceSince(reported.ReceivedAt), reported.Error
	}
	if authoritative {
		if memberFresh {
			out.AcknowledgedGeneration, out.AcknowledgedAt = member.ReplicaGeneration, maintenanceSince(member.ReplicaObservedAt)
		}
		if member.ReplicaError != "" {
			out.Error = member.ReplicaError
		}
	}
	switch {
	case out.Error != "":
		out.State = "refused"
	case !memberFresh:
		return &out
	case out.Generation == 0 && out.AcknowledgedGeneration == 0:
		out.State = "awaiting"
	case out.Generation > 0 && !out.Verified:
		out.State = "unverified"
	case !authoritative:
		// current and behind are claims about the master's number. Without a fresh master
		// there is none, and a member's own copy cannot stand in for it.
		out.State = "unknown"
	case out.Generation != out.AcknowledgedGeneration || out.AcknowledgedGeneration < peak || (authority > 0 && (out.AcknowledgedGeneration < authority || out.Generation < authority)):
		// Show both generations if the reports disagree. Even matching reports
		// can lag the master's authority generation or a newer peer replica.
		out.State = "behind"
	default:
		out.State = "current"
	}
	return &out
}

// clusterResource is one master-owned resource a member must converge, with the master's
// reported observation of this cluster's members.
type clusterResource struct {
	kind, id, name string
	// network is the cluster network registration; nil for every other resource.
	network *protocol.NetworkRegistration
	// storage is the repository an ISO lives on; it is a member obligation only when that
	// repository is cluster-shared.
	storage string
	access  map[string]struct {
		observed time.Time
		err      string
	}
}

// clusterResources reads the mirrored master-owned registrations of a cluster. Every field comes
// from a host report; the rows disappear when the master stops reporting them.
func clusterResources(tx *sql.Tx, cluster string, includeDetached bool) ([]clusterResource, error) {
	table := "active_cluster_resources"
	if includeDetached {
		table = "managed_resources"
	}
	rows, err := tx.Query("SELECT r.command FROM "+table+" r JOIN operations o ON o.id=r.operation_id WHERE r.cluster_id=? AND o.status='succeeded' AND r.kind IN ('storage-register','network-register') ORDER BY r.name,r.id", cluster)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []clusterResource
	for rows.Next() {
		var raw string
		if err = rows.Scan(&raw); err != nil {
			return nil, err
		}
		var cmd protocol.Command
		if json.Unmarshal([]byte(raw), &cmd) != nil {
			continue
		}
		switch {
		case cmd.Storage != nil && protocol.IsClusterSharedStorage(*cmd.Storage):
			v := newClusterResource("storage", cmd.Storage.ID, cmd.Storage.Name)
			for _, access := range cmd.Storage.MemberAccess {
				v.observe(access.HostID, access.ObservedAt, access.Error)
			}
			out = append(out, v)
		case cmd.Network != nil && protocol.IsClusterSharedNetwork(*cmd.Network):
			v := newClusterResource("network", cmd.Network.ID, cmd.Network.Name)
			v.network = cmd.Network
			for _, access := range cmd.Network.MemberAccess {
				v.observe(access.HostID, access.ObservedAt, access.Error)
			}
			out = append(out, v)
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func newClusterResource(kind, id, name string) clusterResource {
	return clusterResource{kind: kind, id: id, name: name, access: map[string]struct {
		observed time.Time
		err      string
	}{}}
}
func (p clusterResource) observe(host string, at time.Time, err string) {
	p.access[host] = struct {
		observed time.Time
		err      string
	}{observed: at, err: err}
}

// memberAccess counts the master's member_access rows for one host: an absent row is a
// member that has not reconciled yet, never a healthy one.
func memberAccess(resources []clusterResource, host string, staleAfter time.Duration) (clusterMemberAccessCounts, []clusterMemberFailure) {
	counts, failures := clusterMemberAccessCounts{}, []clusterMemberFailure{}
	now := time.Now()
	for _, resource := range resources {
		// A host left out of a shared network has nothing to converge.
		if resource.network != nil && resource.network.Kind == "shared" && protocol.LocalBridge(*resource.network, host) == "" {
			continue
		}
		access, ok := resource.access[host]
		switch {
		case !ok || (access.observed.IsZero() && access.err == "awaiting member reconciliation"):
			counts.Pending++
		case access.err != "":
			counts.Failed++
			failures = append(failures, clusterMemberFailure{Kind: resource.kind, ID: resource.id, Name: resource.name, Error: access.err})
		case access.observed.IsZero() || access.observed.After(now) || now.Sub(access.observed) > staleAfter:
			counts.Stale++
		default:
			counts.Healthy++
		}
	}
	return counts, failures
}

// uplinkFailures reports cluster VLAN uplinks mapped to a host whose own inventory does not have
// them. An unmapped member adds nothing: the master's access row carries its detection state.
// The authoritative refusal stays on Core; this only stops an operator waiting for it.
func uplinkFailures(resources []clusterResource, host hostRow, master string, reported []clusterMemberFailure) []clusterMemberFailure {
	out := []clusterMemberFailure{}
	if host.id == "" || len(host.inventory.NICs) == 0 {
		return out
	}
	for _, resource := range resources {
		if resource.network == nil {
			continue
		}
		uplink := protocol.LocalUplink(*resource.network, host.id, master)
		if uplink == "" || slices.ContainsFunc(reported, func(v clusterMemberFailure) bool { return v.Kind == "network" && v.ID == resource.id }) {
			continue
		}
		if err := uplinkObserved(host.inventory, uplink); err != nil {
			out = append(out, clusterMemberFailure{Kind: "network", ID: resource.id, Name: resource.name, Error: err.Error()})
		}
	}
	return out
}

type joinCandidateRow struct {
	Check   string `json:"check"`
	Subject string `json:"subject"`
	Result  string `json:"result"`
	Detail  string `json:"detail"`
}
type joinCandidate struct {
	HostID     string             `json:"host_id"`
	Name       string             `json:"name"`
	Connection string             `json:"connection"`
	Eligible   bool               `json:"eligible"`
	Rows       []joinCandidateRow `json:"rows"`
	// PeerAddress is the host part of the peer origin the host reports for itself, or ""
	// when it reports none; PeerPort is that origin's port, else Core's default. The dialog
	// shows the operator only the address and composes the origin from the two.
	PeerAddress string `json:"peer_address"`
	PeerPort    int    `json:"peer_port"`
}

// clusterJoinCandidates previews what the operator would be choosing. Every row is composed
// from what the two hosts already report; Core still decides every refusal.
func (c *Controller) clusterJoinCandidates(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.scrubClusterJoinInvitations()
	cluster := r.PathValue("id")
	if !nameValid(cluster) {
		fail(w, http.StatusBadRequest, "cluster required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	var site, masterID string
	if err = tx.QueryRow("SELECT site_id,master_host_id FROM clusters WHERE id=?", cluster).Scan(&site, &masterID); err != nil {
		fail(w, http.StatusNotFound, "cluster not found")
		return
	}
	hosts, err := c.clusterHosts(tx)
	if err != nil {
		fail(w, http.StatusInternalServerError, "host lookup failed")
		return
	}
	resources, err := clusterResources(tx, cluster, false)
	if err != nil {
		fail(w, http.StatusInternalServerError, "resource lookup failed")
		return
	}
	siteClusters := map[string]bool{}
	clusterRows, err := tx.Query("SELECT id FROM clusters WHERE site_id=?", site)
	if err != nil {
		fail(w, http.StatusInternalServerError, "cluster lookup failed")
		return
	}
	for clusterRows.Next() {
		var id string
		if clusterRows.Scan(&id) == nil {
			siteClusters[id] = true
		}
	}
	err = clusterRows.Err()
	clusterRows.Close()
	if err != nil {
		fail(w, http.StatusInternalServerError, "cluster lookup failed")
		return
	}
	access, err := readAccountAccess(tx, user)
	if err != nil {
		fail(w, http.StatusInternalServerError, "account lookup failed")
		return
	}
	master := hosts[masterID]
	out := []joinCandidate{}
	for _, host := range hosts {
		// Joining needs cluster.membership in the host's cluster too, so a host without it is not listed.
		if host.clusterID == cluster || !siteClusters[host.clusterID] || host.revoked || !access.allows("cluster.membership", site, host.clusterID) {
			continue
		}
		out = append(out, candidatePreview(tx, host, master, resources))
	}
	slices.SortFunc(out, func(a, b joinCandidate) int {
		if a.Name != b.Name {
			return strings.Compare(a.Name, b.Name)
		}
		return strings.Compare(a.HostID, b.HostID)
	})
	write(w, http.StatusOK, map[string]any{"candidates": out})
}

func candidatePreview(tx *sql.Tx, host, master hostRow, resources []clusterResource) joinCandidate {
	v := joinCandidate{HostID: host.id, Name: host.hostname, Connection: host.connection, Eligible: true, PeerPort: protocol.DefaultClusterPeerPort}
	if host.inventory.Managed != nil {
		if u, err := url.Parse(normalizedHTTPSOrigin(host.inventory.Managed.PeerOrigin)); err == nil && u.Host != "" {
			v.PeerAddress = u.Hostname()
			if port, err := strconv.Atoi(u.Port()); err == nil {
				v.PeerPort = port
			}
		}
	}
	add := func(check, subject, result, detail string) {
		v.Rows = append(v.Rows, joinCandidateRow{Check: check, Subject: subject, Result: result, Detail: detail})
	}
	// Until the host's first report the Controller knows nothing of its cluster, version or
	// resources, so it says only that rather than previewing checks it cannot make.
	if host.seen == "" {
		add("connection", host.hostname, "refuses_join", "this host has not reported to this Controller yet; wait for its first report and open this dialog again")
		v.Eligible = false
		return v
	}
	if host.connection == "fresh" {
		add("connection", host.hostname, "compatible", "reporting now")
	} else {
		add("connection", host.hostname, "refuses_join", "this host is "+host.connection+"; it cannot be given a join command")
	}
	if host.inventory.AgentVersion == master.inventory.AgentVersion {
		add("version", host.inventory.AgentVersion, "compatible", "same Nex Core version as the cluster master")
	} else {
		add("version", host.inventory.AgentVersion, "will_not_converge", "the cluster master runs Nex Core "+master.inventory.AgentVersion+"; update one of them so both run the same version")
	}
	if reason := joinCandidateRefusal(tx, host.id, host.clusterID, host.inventory); reason != "" {
		check := "membership"
		switch {
		case strings.Contains(reason, "managed VMs"):
			check = "vms"
		case strings.Contains(reason, "remote storage"):
			check = "storage"
		}
		add(check, host.hostname, "refuses_join", reason)
	} else {
		add("membership", host.hostname, "compatible", "master of its cluster with no other live members")
	}
	// A joining host detects its own uplink for each cluster VLAN after it joins.
	linkUp := slices.ContainsFunc(host.inventory.NICs, func(nic protocol.NIC) bool {
		return nic.State == "up" && (nic.Kind == "" || nic.Kind == "physical" || nic.Kind == "bond")
	})
	for _, resource := range resources {
		// A joining host is in no shared network until an operator adds it.
		if resource.network == nil || resource.network.Kind == "shared" {
			continue
		}
		subject := fmt.Sprintf("VLAN %d", resource.network.VLAN)
		switch {
		case uplinkObserved(host.inventory, resource.network.Uplink) == nil:
			add("uplink", subject, "compatible", resource.network.Uplink+" present")
		case linkUp:
			add("uplink", subject, "compatible", "uplink is detected after the host joins")
		default:
			add("uplink", subject, "will_not_converge", "no connected network port for this VLAN; choose one after the host joins")
		}
	}
	if baseline := master.inventory.CPUBaseline; baseline != nil && baseline.Model != "" {
		if slices.Contains(host.inventory.CPUModels, baseline.Model) {
			add("cpu", baseline.Model, "compatible", "this host supports the cluster's CPU model")
		} else {
			add("cpu", baseline.Model, "will_not_converge", "this host does not support the cluster's CPU model")
		}
	}
	for _, row := range v.Rows {
		if row.Result == "refuses_join" {
			v.Eligible = false
		}
	}
	return v
}
