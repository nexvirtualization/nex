// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A planned master change and a member eject are one durable command to the current cluster
// master and nothing else. Core runs the whole transfer by itself, so this Controller
// holds no stage, no timer and no generation: a Controller restarted, replaced or
// disconnected mid-transfer keeps nothing to recover and projects the transfer from the
// participants' next reports. The refusals below are only what the mirror already shows
// Core would refuse; Core refuses again, and it is the authority.

// clusterAuthorityFrozen is Core's refusal while another master change holds the freeze. It
// is the one transfer refusal an operator retries unchanged, so it is marked retryable.
const clusterAuthorityFrozen = "cluster authority is frozen for a master change; retry when it completes"

// clusterTransferConflicts are Core's refusals that arrive as a failed operation rather than
// an HTTP status, because the Controller could not see them when the request was made.
var clusterTransferConflicts = []string{
	clusterAuthorityFrozen,
	"cluster authority was handed to another host; this host is no longer the cluster master",
	"cluster membership changed since this request was composed; review the cluster and try again",
	"cluster membership is unavailable",
	"another cluster authority transfer is already in progress on this cluster",
	"only the cluster master starts a master change or an eject",
	"no such member of this cluster",
	"only a ready member with a peer endpoint can become the cluster master",
	"no cluster authority transfer is in progress on this cluster",
	"the cluster authority transfer in progress has another target",
	"the target has already activated this cluster authority; the master change can only go forward",
	"this cluster promotion has powered the old cluster master off; it cannot be cancelled and can only go forward",
}

// Core prefixes this refusal with the removed host's name, so match the suffix.
// A durable eject cannot be cancelled. Treat the refusal as a nonretryable 409.
const clusterEjectForwardOnly = "; the eject can only go forward"

type clusterTransferAPIRequest struct {
	RequestID       string `json:"request_id"`
	HostID          string `json:"host_id"`
	ExpectedVersion uint64 `json:"expected_version,omitempty"`
	Confirmation    string `json:"confirmation,omitempty"`
	// FenceConfirmed and FenceHostIDs belong to the cancel route alone, and are optional:
	// they are the operator's explicit agreement to power the transfer's target off, which
	// Core needs when a handed-off target stops answering and the cluster's authority would
	// otherwise stay with a dead host. Core uses them only in that case and refuses them
	// while the target is reachable. The two are confirmed together or not at all.
	FenceConfirmed bool     `json:"fence_confirmed,omitempty"`
	FenceHostIDs   []string `json:"fence_host_ids,omitempty"`
}

// clusterMasterChangeAPIRequest is the master-change body. It repeats the four fields that
// route accepts rather than reusing the carrier above, so the shared decoder still refuses
// a fence confirmation aimed at the wrong route with a 400.
type clusterMasterChangeAPIRequest struct {
	RequestID       string `json:"request_id"`
	HostID          string `json:"host_id"`
	ExpectedVersion uint64 `json:"expected_version,omitempty"`
	Confirmation    string `json:"confirmation,omitempty"`
}

// clusterEjectAPIRequest and clusterCancelAPIRequest carry only the fields their route accepts:
// the ejected host is the path, and a cancel takes no typed confirmation. The shared
// decoder refuses unknown fields, so a body aimed at the wrong route is a 400, not a
// silently ignored value.
type clusterEjectAPIRequest struct {
	RequestID       string `json:"request_id"`
	ExpectedVersion uint64 `json:"expected_version,omitempty"`
	Confirmation    string `json:"confirmation,omitempty"`
}
type clusterCancelAPIRequest struct {
	RequestID       string   `json:"request_id"`
	HostID          string   `json:"host_id"`
	ExpectedVersion uint64   `json:"expected_version,omitempty"`
	FenceConfirmed  bool     `json:"fence_confirmed,omitempty"`
	FenceHostIDs    []string `json:"fence_host_ids,omitempty"`
}

// clusterCancelFenceRequired is the cancel route's own refusal: the acknowledgement and the
// host it is about are one statement, so half of it is not a confirmation of anything.
const clusterCancelFenceRequired = "to power off the host that was taking over, send fence_confirmed with fence_host_ids naming that host once, or send neither"

// clusterTransferPayload is the replay record: the client request plus the cluster and action it
// addressed, so the same request_id aimed at another cluster, host or action is a changed
// payload rather than a replay.
type clusterTransferPayload struct {
	ClusterID string `json:"cluster_id"`
	Action    string `json:"action"`
	clusterTransferAPIRequest
}

// changeClusterMaster implements POST /api/v1/clusters/{id}/master.
func (c *Controller) changeClusterMaster(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body clusterMasterChangeAPIRequest
	if !decode(w, r, &body) {
		return
	}
	c.submitClusterTransfer(w, user, requestCredential(r), r.PathValue("id"), "master-change", clusterTransferAPIRequest{RequestID: body.RequestID, HostID: body.HostID, ExpectedVersion: body.ExpectedVersion, Confirmation: body.Confirmation})
}

// ejectClusterMember implements DELETE /api/v1/clusters/{id}/members/{host_id}.
func (c *Controller) ejectClusterMember(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body clusterEjectAPIRequest
	if !decode(w, r, &body) {
		return
	}
	c.submitClusterTransfer(w, user, requestCredential(r), r.PathValue("id"), "eject", clusterTransferAPIRequest{RequestID: body.RequestID, HostID: r.PathValue("host_id"), ExpectedVersion: body.ExpectedVersion, Confirmation: body.Confirmation})
}

// cancelClusterMasterChange implements POST /api/v1/clusters/{id}/master/cancel. host_id is the
// transfer's target: Core refuses a cancel that names a different one, and after the
// hand-off it refuses the cancel itself, because a master change can only go forward.
func (c *Controller) cancelClusterMasterChange(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body clusterCancelAPIRequest
	if !decode(w, r, &body) {
		return
	}
	request := clusterTransferAPIRequest{RequestID: body.RequestID, HostID: body.HostID, ExpectedVersion: body.ExpectedVersion, FenceConfirmed: body.FenceConfirmed}
	if body.FenceConfirmed != (len(body.FenceHostIDs) != 0) {
		fail(w, http.StatusBadRequest, clusterCancelFenceRequired)
		return
	}
	if body.FenceConfirmed {
		fenced, err := normalisedFenceHostIDs(body.FenceHostIDs, clusterCancelFenceRequired)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		request.FenceHostIDs = fenced
	}
	c.submitClusterTransfer(w, user, requestCredential(r), r.PathValue("id"), "transfer-cancel", request)
}

// submitClusterTransfer journals exactly one cluster-transfer command, addressed to the current
// master. Every route above ends here, so the replay, refusal and audit behavior cannot
// differ between them.
func (c *Controller) submitClusterTransfer(w http.ResponseWriter, user, credential, cluster, action string, body clusterTransferAPIRequest) {
	if !nameValid(cluster) || !nameValid(body.RequestID) || !nameValid(body.HostID) {
		fail(w, http.StatusBadRequest, clusterTransferRequired(action))
		return
	}
	payload := clusterTransferPayload{ClusterID: cluster, Action: action, clusterTransferAPIRequest: body}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "cluster-transfer", payload) {
		return
	}
	master, status, err := c.clusterTransferTarget(tx, cluster, body.HostID, action, body.ExpectedVersion, body.Confirmation)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	if status, fenceErr := mirroredFenceHostsOfCluster(tx, user, cluster, body.FenceHostIDs); fenceErr != nil {
		fail(w, status, fenceErr.Error())
		return
	}
	opID := random()
	cmd := protocol.Command{OperationID: opID, Kind: "cluster-transfer", Cluster: &protocol.ClusterCommand{
		RequestID:       body.RequestID,
		Action:          action,
		Membership:      protocol.ClusterMembership{MasterHostID: master},
		MemberHostID:    body.HostID,
		ExpectedVersion: body.ExpectedVersion,
		FenceConfirmed:  body.FenceConfirmed,
		FenceHostIDs:    body.FenceHostIDs,
	}}
	op, err := c.saveResource(tx, user, credential, body.RequestID, cluster, master, body.HostID, "cluster-transfer:"+body.HostID+":"+opID, cmd, payload)
	if err != nil || c.audit(tx, user, credential, "cluster."+action, cluster) != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the request")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

type clusterTransferRoute struct {
	required, purpose string
}

var clusterTransferRoutes = map[string]clusterTransferRoute{
	"eject":           {required: "cluster, host and a stable request_id are required", purpose: "eject a member"},
	"transfer-cancel": {required: "cluster, stable request_id and the transfer target host_id are required", purpose: "cancel a master change"},
	"master-change":   {required: "cluster, stable request_id and the new master host_id are required", purpose: "change the cluster master"},
}

func clusterTransferRequired(action string) string {
	if route, ok := clusterTransferRoutes[action]; ok {
		return route.required
	}
	return clusterTransferRoutes["master-change"].required
}

func clusterTransferPurpose(action string) string {
	if route, ok := clusterTransferRoutes[action]; ok {
		return route.purpose
	}
	return clusterTransferRoutes["master-change"].purpose
}

// clusterTransferTarget returns the master the command must be addressed to, or the refusal
// the mirror already justifies with the status it must be reported with.
func (c *Controller) clusterTransferTarget(tx *sql.Tx, cluster, host, action string, expected uint64, confirmation string) (string, int, error) {
	var clusterName, hostname string
	if status, err := hostKnown(tx, host); err != nil {
		return "", status, err
	}
	master, status, err := c.freshClusterMaster(tx, cluster, clusterTransferPurpose(action))
	if err != nil {
		return "", status, err
	}
	if err = tx.QueryRow("SELECT name FROM clusters WHERE id=?", cluster).Scan(&clusterName); err != nil {
		return "", http.StatusNotFound, fmt.Errorf("cluster not found")
	}
	if err = tx.QueryRow("SELECT hostname FROM hosts WHERE id=?", host).Scan(&hostname); err != nil {
		return "", http.StatusNotFound, fmt.Errorf("host not found")
	}
	// A master change freezes every cluster authority write until it completes and an eject
	// removes a host from the cluster, so both are typed by the operator: the cluster's name for
	// the change, the ejected host's name for the eject.
	switch action {
	case "master-change":
		if !confirmedName(confirmation, clusterName) {
			return "", http.StatusBadRequest, fmt.Errorf("the confirmation must be the cluster name %q", clusterName)
		}
	case "eject":
		if !confirmedName(confirmation, hostname) {
			return "", http.StatusBadRequest, fmt.Errorf("the confirmation must be the host name %q", hostname)
		}
	}
	inv, err := hostInventory(tx, master)
	if err != nil {
		return "", http.StatusInternalServerError, fmt.Errorf("inventory unavailable")
	}
	membership := reportedMembership(inv)
	if membership == nil {
		return "", http.StatusConflict, fmt.Errorf("the cluster master has not reported its membership; %s", clusterTransferUnreported(action))
	}
	member := maintenanceMember(membership, host)
	switch action {
	case "master-change":
		if host == master {
			return "", http.StatusConflict, fmt.Errorf("this host is already the cluster master")
		}
		if member == nil {
			return "", http.StatusConflict, fmt.Errorf("no such member of this cluster")
		}
		if member.Status != "ready" || member.PeerOrigin == "" {
			return "", http.StatusConflict, fmt.Errorf("only a ready member with a peer endpoint can become the cluster master")
		}
		if err = c.managedHost(tx, cluster, host); err != nil {
			return "", http.StatusConflict, fmt.Errorf("the selected host must be online and reporting to become the cluster master")
		}
	case "eject":
		if host == master {
			return "", http.StatusConflict, fmt.Errorf("the cluster master cannot be ejected; change the cluster master first")
		}
		// The ejected host may be unreachable: Core ejects it and the host learns of it
		// when it returns, so neither its freshness nor its capability list is gated here.
		if member == nil {
			return "", http.StatusConflict, fmt.Errorf("no such member of this cluster")
		}
	}
	if expected != 0 && expected != membership.Generation {
		return "", http.StatusConflict, fmt.Errorf("the cluster's members changed since you loaded this page; reload and try again")
	}
	// A cancel is what ends a transfer in progress, so only the two that start one are
	// refused for it.
	if action != "transfer-cancel" && inv.Managed != nil && inv.Managed.Transfer != nil && inv.Managed.Transfer.Status == "pending" {
		return "", http.StatusConflict, fmt.Errorf("another cluster authority transfer is already in progress on this cluster")
	}
	return master, 0, nil
}

// confirmedName compares a typed confirmation with the name the operator was shown.
func confirmedName(confirmation, name string) bool {
	return name != "" && strings.EqualFold(strings.TrimSpace(confirmation), strings.TrimSpace(name))
}

func clusterTransferUnreported(action string) string {
	switch action {
	case "eject":
		return "a member cannot be ejected yet"
	case "transfer-cancel":
		return "a master change cannot be cancelled yet"
	}
	return "a master change cannot be started yet"
}

// clusterTransferOperation is the newest cluster-transfer command this Controller holds for a
// cluster, so an asynchronous Core refusal is visible where the operator acted. Conflict
// marks refusals a synchronous route would have answered with 409; Retryable marks the one
// sentence an operator retries unchanged once the current transfer completes.
type clusterTransferOperation struct {
	OperationID string `json:"operation_id"`
	Action      string `json:"action"`
	Status      string `json:"status"`
	Error       string `json:"error"`
	// A successful fence-backed cancellation can carry an explanation for the
	// operator. Keep Error empty so clients do not show a failed transfer.
	Reason    string `json:"reason"`
	Conflict  bool   `json:"conflict"`
	Retryable bool   `json:"retryable"`
}

// masterClaimants lists conflicts the Controller cannot resolve by adoption.
// A rival at the same generation has no precedence. A newer report naming a third
// host needs confirmation from that host. A newer self-claim goes to adoptReportedMaster.
func masterClaimants(hosts map[string]hostRow, cluster, master string, generation uint64) []string {
	out := []string{}
	for id, host := range hosts {
		if id == master {
			continue
		}
		claim := reportedMembership(host.inventory)
		if claim == nil || claim.Valid() != nil || claim.ClusterID != cluster {
			continue
		}
		rival := claim.MasterHostID == id && claim.Generation == generation
		thirdHost := claim.MasterHostID != id && claim.MasterHostID != master && claim.Generation > generation
		if !rival && !thirdHost {
			continue
		}
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// memberTransfer ignores stale reports because the transfer may have advanced.
func memberTransfer(host hostRow) *protocol.ClusterTransferStatus {
	if host.id == "" || host.connection != "fresh" || host.inventory.Managed == nil {
		return nil
	}
	return host.inventory.Managed.Transfer
}

// adoptReportedMaster updates the recorded master and moves the mirrors once it enrolls.
// A member controls its own report, so a self-claim needs corroboration from the
// recorded membership. It must be older or name the same master at the same generation.
// Equal-generation rivals and uncorroborated claims cannot displace the recorded master.
//
// On a replacement Controller, the first member to reconnect may hold the master row.
// It can yield that row to the master it names even before that host enrolls.
// Until then, clusterRecordNaming checks the cluster record reported by enrolled hosts.
func (c *Controller) adoptReportedMaster(tx *sql.Tx, host string, inventory *protocol.Inventory) error {
	if inventory == nil || inventory.Managed == nil || inventory.Managed.Membership == nil {
		return nil
	}
	claim := inventory.Managed.Membership
	if claim.Valid() != nil {
		return nil
	}
	var site, current, master string
	err := tx.QueryRow("SELECT p.site_id,h.cluster_id,p.master_host_id FROM hosts h JOIN clusters p ON p.id=h.cluster_id WHERE h.id=?", host).Scan(&site, &current, &master)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	mirrored, err := clusterMembershipProjection(tx, current)
	if err != nil {
		return err
	}
	if claim.ClusterID == current && mirrored != nil && claim.Generation < mirrored.Generation {
		return nil
	}
	if claim.MasterHostID != host {
		// Only the recorded master can give the row away, and only within its own cluster.
		if claim.ClusterID != current || master != host {
			return nil
		}
		if err = c.moveRecordedMaster(tx, host, current, claim.MasterHostID); err != nil {
			return err
		}
		// A member-first reconnect can disclaim assumed mastery, but its payload
		// is not authenticated master evidence about anyone else's ejection.
		if mirrored == nil || mirrored.MasterHostID != host {
			return nil
		}
		return recordClusterMembership(tx, claim)
	}
	if claim.ClusterID != current {
		return c.adoptReinitializedCluster(tx, host, site, current, master, claim)
	}
	if master == host {
		return recordClusterMembership(tx, claim)
	}
	if mirrored == nil {
		inv, invErr := hostInventory(tx, master)
		switch {
		case invErr == sql.ErrNoRows:
			if mirrored, invErr = clusterRecordNaming(tx, current, master); invErr != nil {
				return invErr
			}
		case invErr != nil:
			return invErr
		default:
			mirrored = reportedMembership(inv)
		}
	}
	if mirrored == nil || mirrored.ClusterID != current {
		return nil
	}
	for _, member := range mirrored.Members {
		if member.HostID == host && member.Status == "ejected" {
			return nil
		}
	}
	if claim.Generation <= mirrored.Generation && mirrored.MasterHostID != host {
		return nil
	}
	if err = c.moveRecordedMaster(tx, host, current, host); err != nil {
		return err
	}
	return recordClusterMembership(tx, claim)
}

// moveRecordedMaster records the master the cluster names and, when that host is enrolled here,
// moves the cluster's mirror rows to it. A master that is not enrolled cannot hold them; they
// move when it enrolls or when the cluster names an enrolled master. The name comes out of a
// report its reporter fully controls, so a host enrolled in another cluster is refused: it
// would take this cluster's row and mirrors to a host that never refreshes them.
func (c *Controller) moveRecordedMaster(tx *sql.Tx, reporter, cluster, master string) error {
	var enrolled string
	err := tx.QueryRow("SELECT cluster_id FROM hosts WHERE id=?", master).Scan(&enrolled)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if err == nil && enrolled != cluster {
		return nil
	}
	if _, err = tx.Exec("UPDATE clusters SET master_host_id=? WHERE id=?", master, cluster); err != nil {
		return err
	}
	if enrolled == cluster {
		if err = rekeyClusterMirrors(tx, cluster, master); err != nil {
			return err
		}
	}
	return c.audit(tx, "host:"+reporter, "", "cluster.master.adopt", cluster)
}

// clusterRecordNaming is the cluster's record naming master, as the cluster's enrolled hosts reported
// it. It stands in for the mirrored membership of a recorded master that has never enrolled
// with this Controller: a replacement Controller whose old master is gone. Each report is a
// payload its member controls, so the record is the conservative combination of them: the
// highest generation any of them claims, which a promotion must exceed, and only the hosts
// every one of them lists with the same status, so no single member can admit a host of its
// choosing.
func clusterRecordNaming(tx *sql.Tx, cluster, master string) (*protocol.ClusterMembership, error) {
	rows, err := tx.Query("SELECT inventory FROM hosts WHERE cluster_id=? AND revoked=0 AND inventory IS NOT NULL", cluster)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []*protocol.ClusterMembership
	for rows.Next() {
		var raw string
		var inv protocol.Inventory
		if err = rows.Scan(&raw); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(raw), &inv) != nil {
			continue
		}
		if m := reportedMembership(inv); m != nil && m.Valid() == nil && m.ClusterID == cluster && m.MasterHostID == master {
			records = append(records, m)
		}
	}
	if err = rows.Err(); err != nil || len(records) == 0 {
		return nil, err
	}
	newest := records[0]
	for _, record := range records {
		if record.Generation > newest.Generation {
			newest = record
		}
	}
	combined := *newest
	combined.Members = nil
	for _, member := range newest.Members {
		agreed := true
		for _, record := range records {
			if other := maintenanceMember(record, member.HostID); other == nil || other.Status != member.Status {
				agreed = false
			}
		}
		if agreed {
			combined.Members = append(combined.Members, member)
		}
	}
	return &combined, nil
}

// rekeyClusterMirrors points the cluster's shared storage, network and shared-storage media mirror
// rows at the recorded master, because those rows are refreshed and pruned only by the recorded
// master and would otherwise go stale on a host that does not own them. It moves no content: every
// field is still replaced by the master's next report.
func rekeyClusterMirrors(tx *sql.Tx, cluster, to string) error {
	resources, err := clusterResources(tx, cluster, true)
	if err != nil {
		return err
	}
	kinds := map[string]string{"storage": "storage-register", "network": "network-register"}
	sharedStorage := map[string]bool{}
	for _, resource := range resources {
		if resource.kind == "storage" {
			sharedStorage[resource.id] = true
		}
		if _, err = tx.Exec("UPDATE managed_resources SET host_id=? WHERE id=? AND kind=? AND cluster_id=?", to, resource.id, kinds[resource.kind], cluster); err != nil {
			return err
		}
	}
	if len(sharedStorage) == 0 {
		return nil
	}
	// A queued import stays with the host its operation is dispatched to; only settled ISOs move.
	rows, err := tx.Query("SELECT r.id,r.command FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='iso-import' AND r.cluster_id=? AND o.status='succeeded'", cluster)
	if err != nil {
		return err
	}
	var mediaIDs []string
	for rows.Next() {
		var id, raw string
		if err = rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return err
		}
		var cmd protocol.Command
		if json.Unmarshal([]byte(raw), &cmd) == nil && cmd.Media != nil && sharedStorage[cmd.Media.StorageID] {
			mediaIDs = append(mediaIDs, id)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, id := range mediaIDs {
		if _, err = tx.Exec("UPDATE managed_resources SET host_id=? WHERE id=? AND kind='iso-import' AND cluster_id=?", to, id, cluster); err != nil {
			return err
		}
	}
	return nil
}

// adoptReinitializedCluster keeps the ejected host's identity, enrollment and site
// when it forms a single-host cluster. Only the old master can confirm ejection.
// If another host is recorded as master, wait until its mirrored membership omits
// this host, then adopt the new cluster on the host's next report.
func (c *Controller) adoptReinitializedCluster(tx *sql.Tx, host, site, current, master string, claim *protocol.ClusterMembership) error {
	if len(claim.Members) != 1 || claim.Members[0].HostID != host {
		return nil
	}
	if master != host {
		mirrored, err := clusterMembershipProjection(tx, current)
		if err != nil {
			return err
		}
		if mirrored == nil {
			inv, err := hostInventory(tx, master)
			if err != nil {
				return err
			}
			mirrored = reportedMembership(inv)
		}
		if mirrored == nil || maintenanceMember(mirrored, host) != nil {
			return nil
		}
	}
	var existing int
	if err := tx.QueryRow("SELECT count(*) FROM clusters WHERE id=?", claim.ClusterID).Scan(&existing); err != nil || existing != 0 {
		return err
	}
	var hostname string
	if err := tx.QueryRow("SELECT hostname FROM hosts WHERE id=?", host).Scan(&hostname); err != nil {
		return err
	}
	name := claim.Name
	if name == "" {
		name = hostname + " cluster"
	}
	if _, err := tx.Exec("INSERT INTO clusters(id,site_id,name,master_host_id) VALUES(?,?,?,?)", claim.ClusterID, site, name, host); err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE hosts SET cluster_id=? WHERE id=?", claim.ClusterID, host); err != nil {
		return err
	}
	if err := c.audit(tx, "host:"+host, "", "cluster.create", claim.ClusterID); err != nil {
		return err
	}
	return recordClusterMembership(tx, claim)
}

// initClusterMembershipProjection retains one exact authenticated Core membership report
// per cluster, not Controller authority. Core owns the durable record; a replacement
// Controller rebuilds this disposable projection from Core. Enrollment and handoff
// observation gaps must not turn absence of a new report into reactivation.
func (c *Controller) initClusterMembershipProjection() error {
	rows, err := c.db.Query("SELECT p.id,p.master_host_id,h.inventory FROM clusters p JOIN hosts h ON h.id=p.master_host_id AND h.cluster_id=p.id WHERE p.membership IS NULL AND h.inventory IS NOT NULL")
	if err != nil {
		return err
	}
	snapshots := map[string]string{}
	for rows.Next() {
		var cluster, master, raw string
		if err = rows.Scan(&cluster, &master, &raw); err != nil {
			break
		}
		var inv protocol.Inventory
		if json.Unmarshal([]byte(raw), &inv) != nil {
			continue
		}
		membership := reportedMembership(inv)
		if membership == nil || membership.Valid() != nil || membership.ClusterID != cluster || membership.MasterHostID != master {
			continue
		}
		data, marshalErr := json.Marshal(membership)
		if marshalErr != nil {
			err = marshalErr
			break
		}
		snapshots[cluster] = string(data)
	}
	rowErr := rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if rowErr != nil {
		return rowErr
	}
	for cluster, raw := range snapshots {
		if _, err = c.db.Exec("UPDATE clusters SET membership=? WHERE id=? AND membership IS NULL", raw, cluster); err != nil {
			return err
		}
	}
	return nil
}

func clusterMembershipProjection(tx *sql.Tx, cluster string) (*protocol.ClusterMembership, error) {
	var raw sql.NullString
	if err := tx.QueryRow("SELECT membership FROM clusters WHERE id=?", cluster).Scan(&raw); err != nil {
		return nil, err
	}
	if !raw.Valid {
		return nil, nil
	}
	var membership protocol.ClusterMembership
	if err := json.Unmarshal([]byte(raw.String), &membership); err != nil {
		return nil, err
	}
	return &membership, nil
}

// recordClusterMembership is called only after master/adoption evidence was accepted.
// A source-first handoff keeps that source's membership until its successor reports
// an equal or newer generation; a new ready generation can replace an eject.
func recordClusterMembership(tx *sql.Tx, claim *protocol.ClusterMembership) error {
	master, _, err := clusterMasterOf(tx, claim.ClusterID)
	if err != nil || master != claim.MasterHostID {
		return nil
	}
	previous, err := clusterMembershipProjection(tx, claim.ClusterID)
	if err != nil {
		return err
	}
	if previous != nil && previous.Generation > claim.Generation {
		return nil
	}
	raw, err := json.Marshal(claim)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE clusters SET membership=? WHERE id=?", string(raw), claim.ClusterID); err != nil {
		return err
	}
	// Ready members exist even without VMs or a connection to this Controller. These
	// disposable projections grant no credentials and carry no runtime observations.
	// An existing identity, including a revoked or foreign-cluster host, is untouched.
	for _, member := range claim.Members {
		if member.Status != "ready" {
			continue
		}
		if _, err = tx.Exec("INSERT INTO hosts(id,cluster_id,hostname) VALUES(?,?,?) ON CONFLICT(id) DO NOTHING", member.HostID, claim.ClusterID, member.Hostname); err != nil {
			return err
		}
	}
	return nil
}
