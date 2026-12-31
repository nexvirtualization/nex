// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type applianceRequest struct {
	RequestID string `json:"request_id"`
	ClusterID string `json:"cluster_id,omitempty"`
	HostID    string `json:"host_id"`
	VMID      string `json:"vm_id"`
	Name      string `json:"name"`
}

type managedAppliance struct {
	ID          string                 `json:"id"`
	ClusterID   string                 `json:"cluster_id"`
	HostID      string                 `json:"host_id"`
	Name        string                 `json:"name"`
	Role        string                 `json:"role"`
	Protected   bool                   `json:"protected"`
	State       string                 `json:"state"`
	Freshness   string                 `json:"freshness"`
	Spec        *protocol.VMCreateSpec `json:"spec,omitempty"`
	OperationID string                 `json:"operation_id,omitempty"`
	Status      string                 `json:"status,omitempty"`
	Error       string                 `json:"error,omitempty"`
	// Guest is the host's latest guest-agent and console-channel observation of a
	// running VM; absent when the VM is not running or the host predates it.
	Guest      *protocol.GuestInfo  `json:"guest,omitempty"`
	DetectedOS *protocol.DetectedOS `json:"detected_os,omitempty"`
	// Usage is the host's latest resource observation of a VM observed running in a fresh
	// report; omitted otherwise.
	Usage *protocol.VMUsage `json:"usage,omitempty"`
	// PendingMigration is the cluster master's record of a move in progress; Migration is this
	// Controller's newest move request for the VM, other than a powered-off confirmation of an
	// open move, and how it ended.
	PendingMigration *protocol.ClusterVMMigration `json:"pending_migration,omitempty"`
	Migration        *protocol.Operation          `json:"migration,omitempty"`
	// CrossSite is the source cluster master's record of a move to another cluster, kept until
	// the source copy is removed; CrossSiteRequest is this Controller's newest request for it.
	CrossSiteMoves   []protocol.ClusterVMCrossSite `json:"cross_site_moves,omitempty"`
	CrossSite        *protocol.ClusterVMCrossSite  `json:"cross_site,omitempty"`
	CrossSiteRequest *protocol.Operation           `json:"cross_site_request,omitempty"`
	// RetainedOriginals is set when the VM's host reports originals it kept.
	RetainedOriginals bool `json:"retained_originals,omitempty"`
	// SourceClusterID is the cluster a recovered VM came from; its old backups are still its own.
	SourceClusterID string `json:"source_cluster_id,omitempty"`
	// Conflict is the cluster master's note that another host also has this VM's ID, or another
	// VM uses one of its MAC addresses.
	Conflict string `json:"conflict,omitempty"`
}

// masterManaged returns the cluster master's last managed report, only while it reports this cluster
// with itself as master. cache is keyed by master host id within one list request so the
// inventory JSON is unmarshaled once per master instead of once per VM; it is read even while
// the master is offline, so historical OS stays visible.
func masterManaged(cache map[string]*protocol.ManagedState, cluster, master string, raw sql.NullString) *protocol.ManagedState {
	if master == "" || !raw.Valid {
		return nil
	}
	managed, cached := cache[master]
	if !cached {
		var inv protocol.Inventory
		if json.Unmarshal([]byte(raw.String), &inv) != nil || inv.Managed == nil {
			cache[master] = nil
			return nil
		}
		if m := inv.Managed.Membership; m == nil || m.Valid() != nil || m.ClusterID != cluster || m.MasterHostID != master {
			cache[master] = nil
			return nil
		}
		cache[master] = inv.Managed
		managed = inv.Managed
	}
	return managed
}

func reportedDetectedOS(managed *protocol.ManagedState, id string) *protocol.DetectedOS {
	if managed == nil {
		return nil
	}
	os, ok := managed.DetectedOS[id]
	if !ok || os.Valid() != nil {
		return nil
	}
	return &os
}

func reportedMigration(managed *protocol.ManagedState, id string) *protocol.ClusterVMMigration {
	if managed == nil {
		return nil
	}
	for _, m := range managed.ClusterVMMigrations {
		if m.VMID == id {
			return &m
		}
	}
	return nil
}

type retainedReport struct {
	vms map[string]bool
}

func applianceUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' || s != strings.ToLower(s) {
		return false
	}
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		return false
	}
	for _, v := range b {
		if v != 0 {
			return true
		}
	}
	return false
}

// A persisted VM state is history, never proof of its current power state.
func (c *Controller) applianceObservation(host, id string, revoked bool, raw sql.NullString) (string, string) {
	state, fresh, _, _ := c.observeVM(host, id, revoked, raw)
	return state, fresh
}

// observeVM is applianceObservation with the guest and usage observations of a fresh running VM.
func (c *Controller) observeVM(host, id string, revoked bool, raw sql.NullString) (string, string, *protocol.GuestInfo, *protocol.VMUsage) {
	if revoked {
		return "unknown", "revoked", nil, nil
	}
	c.mu.Lock()
	fresh := c.observationFreshness(host + "/libvirt")
	if seen, ok := c.seen[host]; !ok {
		fresh = "unknown"
	} else if time.Since(seen) > c.cfg.StaleAfter {
		fresh = "stale"
	}
	c.mu.Unlock()
	if fresh != "fresh" {
		return "unknown", fresh, nil, nil
	}
	if !raw.Valid {
		return "unknown", "unknown", nil, nil
	}
	inv, err := c.invCache.getOrParse(host, raw.String)
	if err != nil {
		return "unknown", "unknown", nil, nil
	}
	healthy := false
	for _, check := range inv.Checks {
		if check.Name == "libvirt" && check.Status == "healthy" {
			healthy = true
		}
	}
	if !healthy {
		return "unknown", "unknown", nil, nil
	}
	for _, vm := range inv.VMs {
		if strings.EqualFold(vm.ID, id) {
			return vm.State, "fresh", vm.Guest, vm.Usage
		}
	}
	return "unknown", "fresh", nil, nil
}

func (c *Controller) adoptAppliance(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var v applianceRequest
	if !decode(w, r, &v) {
		return
	}
	if !applianceUUID(v.VMID) || !nameValid(v.RequestID) || !nameValid(v.Name) || !nameValid(v.HostID) || (v.ClusterID != "" && !nameValid(v.ClusterID)) {
		fail(w, 400, "valid lowercase VM UUID, name, host_id, optional cluster_id and stable request_id required")
		return
	}
	v.Name = strings.TrimSpace(v.Name)
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	// The cluster is the host's own; a supplied cluster_id only confirms it.
	var cluster string
	var revoked bool
	var inv sql.NullString
	if err = tx.QueryRow("SELECT cluster_id,revoked,inventory FROM active_cluster_hosts WHERE id=?", v.HostID).Scan(&cluster, &revoked, &inv); err == sql.ErrNoRows {
		fail(w, 404, "host not found")
		return
	} else if err != nil {
		fail(w, 500, "host lookup failed")
		return
	}
	if v.ClusterID != "" && v.ClusterID != cluster {
		fail(w, 409, "cluster_id does not match the host's cluster")
		return
	}
	v.ClusterID = cluster
	var managedCount int
	if tx.QueryRow("SELECT count(*) FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id=? AND o.status!='failed'", v.VMID).Scan(&managedCount) != nil {
		fail(w, 500, "VM ownership lookup failed")
		return
	}
	if managedCount > 0 {
		fail(w, 409, "Nex already manages this VM")
		return
	}
	var old applianceRequest
	err = tx.QueryRow("SELECT id,cluster_id,host_id,name,request_id FROM appliances WHERE request_id=? OR id=?", v.RequestID, v.VMID).Scan(&old.VMID, &old.ClusterID, &old.HostID, &old.Name, &old.RequestID)
	if err == nil {
		if old != v {
			fail(w, 409, "this VM is already being adopted, or request_id was used for a different request")
			return
		}
		write(w, 200, map[string]string{"id": v.VMID, "cluster_id": v.ClusterID, "host_id": v.HostID})
		return
	}
	if err != sql.ErrNoRows {
		fail(w, 500, "adoption lookup failed")
		return
	}
	if revoked {
		fail(w, 409, "host must be active in its cluster")
		return
	}
	state, fresh := c.applianceObservation(v.HostID, v.VMID, revoked, inv)
	if fresh != "fresh" || state == "unknown" || state == "" {
		fail(w, 409, "the host has not reported this VM yet; wait for its next report and try again")
		return
	}
	// Refuse a UUID observed on another host; registration is not a fencing decision.
	rows, err := tx.Query("SELECT inventory FROM hosts WHERE id<>?", v.HostID)
	if err != nil {
		fail(w, 500, "ownership lookup failed")
		return
	}
	conflict := false
	for rows.Next() {
		var raw sql.NullString
		if err = rows.Scan(&raw); err != nil {
			break
		}
		if !raw.Valid {
			continue
		}
		var other protocol.Inventory
		if err = json.Unmarshal([]byte(raw.String), &other); err != nil {
			break
		}
		for _, vm := range other.VMs {
			if strings.EqualFold(vm.ID, v.VMID) {
				conflict = true
			}
		}
	}
	rowErr := rows.Err()
	rows.Close()
	if err != nil || rowErr != nil {
		fail(w, 500, "ownership inventory invalid")
		return
	}
	if conflict {
		fail(w, 409, "another host also reports this VM; resolve which host owns it first")
		return
	}
	_, err = tx.Exec("INSERT INTO appliances VALUES(?,?,?,?,?)", v.VMID, v.ClusterID, v.HostID, v.Name, v.RequestID)
	if err != nil || c.audit(tx, user, requestCredential(r), "appliance.adopt", v.VMID) != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the adoption")
		return
	}
	write(w, 201, map[string]string{"id": v.VMID, "cluster_id": v.ClusterID, "host_id": v.HostID})
}

func (c *Controller) appliances(w http.ResponseWriter, r *http.Request, user, csrf string) {
	out, err := c.readAppliances()
	if err != nil {
		fail(w, 500, "VM lookup failed")
		return
	}
	write(w, 200, out)
}

func (c *Controller) readAppliances() ([]managedAppliance, error) {
	return c.readAppliancesQ(c.readDB)
}

func (c *Controller) readAppliancesQ(q sqlQuerier) ([]managedAppliance, error) {
	rows, err := q.Query("SELECT a.id,a.cluster_id,a.host_id,a.name,h.revoked,h.inventory,p.master_host_id,m.inventory FROM appliances a JOIN active_cluster_hosts h ON h.id=a.host_id AND h.cluster_id=a.cluster_id JOIN clusters p ON p.id=a.cluster_id LEFT JOIN hosts m ON m.id=p.master_host_id AND m.cluster_id=p.id AND m.revoked=0 ORDER BY a.name,a.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []managedAppliance{}
	detectedCache := map[string]*protocol.ManagedState{}
	masterManagedCached := func(cache map[string]*protocol.ManagedState, cluster, master string, raw sql.NullString) *protocol.ManagedState {
		if master == "" || cluster == "" {
			return nil
		}
		key := cluster + "\x00" + master
		if m, ok := cache[key]; ok {
			return m
		}
		var m *protocol.ManagedState
		if raw.Valid {
			if inv, err := c.invCache.getOrParse(master, raw.String); err == nil && inv.Managed != nil {
				if mem := inv.Managed.Membership; mem != nil && mem.Valid() == nil && mem.ClusterID == cluster && mem.MasterHostID == master {
					m = inv.Managed
				}
			}
		}
		cache[key] = m
		return m
	}
	for rows.Next() {
		v := managedAppliance{Role: "controller", Protected: true}
		var revoked bool
		var raw, masterRaw sql.NullString
		var master string
		if err := rows.Scan(&v.ID, &v.ClusterID, &v.HostID, &v.Name, &revoked, &raw, &master, &masterRaw); err != nil {
			return nil, err
		}
		v.State, v.Freshness, v.Guest, v.Usage = c.observeVM(v.HostID, v.ID, revoked, raw)
		v.DetectedOS = reportedDetectedOS(masterManagedCached(detectedCache, v.ClusterID, master, masterRaw), v.ID)
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	migrations, err := c.lastMigrationsQ(q)
	if err != nil {
		return nil, err
	}
	crossSite, err := c.crossSiteRecordsQ(q)
	if err != nil {
		return nil, err
	}
	crossSiteOps, err := c.crossSiteRequestsQ(q)
	if err != nil {
		return nil, err
	}
	managed, err := q.Query("SELECT r.command,o.status,o.error,h.revoked,h.inventory,p.master_host_id,m.inventory FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id JOIN hosts h ON h.id=r.host_id JOIN clusters p ON p.id=r.cluster_id LEFT JOIN hosts m ON m.id=p.master_host_id AND m.cluster_id=p.id AND m.revoked=0 WHERE r.kind='vm-create' AND o.status!='failed' ORDER BY r.name,r.id")
	if err != nil {
		return nil, err
	}
	defer managed.Close()
	retainedCache := map[string]retainedReport{}
	retainedOwners := map[string]map[string]protocol.ClusterVMOwnership{}
	for managed.Next() {
		var command string
		var v managedAppliance
		var raw, masterRaw sql.NullString
		var master string
		var revoked bool
		if err := managed.Scan(&command, &v.Status, &v.Error, &revoked, &raw, &master, &masterRaw); err != nil {
			return nil, err
		}
		var cmd protocol.Command
		if json.Unmarshal([]byte(command), &cmd) != nil || cmd.VM == nil {
			return nil, errors.New("VM decode failed")
		}
		v.ID = cmd.VM.ID
		v.ClusterID = cmd.VM.ClusterID
		v.HostID = cmd.VM.HostID
		v.Name = cmd.VM.Name
		v.Role = "guest"
		// Interfaces are reported with their effective addresses so an edit can name them.
		spec := *cmd.VM
		spec.NICs = append([]protocol.VMNIC{}, spec.NICs...)
		for i := range spec.NICs {
			spec.NICs[i].MAC = protocol.NICMAC(spec.ID, i, spec.NICs[i])
		}
		v.Spec = &spec
		v.OperationID = cmd.OperationID
		v.State, v.Freshness, v.Guest, v.Usage = c.observeVM(v.HostID, v.ID, revoked, raw)
		reported := masterManagedCached(detectedCache, v.ClusterID, master, masterRaw)
		v.DetectedOS = reportedDetectedOS(reported, v.ID)
		v.PendingMigration = reportedMigration(reported, v.ID)
		if rrep, cached := retainedCache[v.HostID]; cached {
			v.RetainedOriginals = rrep.vms[v.ID]
		} else {
			var rrep retainedReport
			if raw.Valid {
				if inv, err := c.invCache.getOrParse(v.HostID, raw.String); err == nil && inv.Managed != nil {
					rrep.vms = map[string]bool{}
					for _, vm := range inv.Managed.RetainedOriginals {
						rrep.vms[vm] = true
					}
				}
			}
			retainedCache[v.HostID] = rrep
			v.RetainedOriginals = rrep.vms[v.ID]
		}
		if reported != nil && reported.ClusterVMOwnersReported {
			owners, cached := retainedOwners[master]
			if !cached {
				owners = make(map[string]protocol.ClusterVMOwnership, len(reported.ClusterVMOwners))
				for _, owner := range reported.ClusterVMOwners {
					owners[owner.VMID] = owner
				}
				retainedOwners[master] = owners
			}
			owner := owners[v.ID]
			if owner.ClusterID == v.ClusterID && owner.HostID == v.HostID {
				v.SourceClusterID, v.Conflict = owner.SourceClusterID, owner.Conflict
			}
		}
		if last, ok := migrations[v.ID]; ok {
			v.Migration = &last
		}
		if reported, ok := crossSite[v.ID]; ok {
			for _, move := range reported {
				v.CrossSiteMoves = append(v.CrossSiteMoves, move)
			}
			record := reported[len(reported)-1]
			v.CrossSite = &record
		}
		if last, ok := crossSiteOps[v.ID]; ok {
			v.CrossSiteRequest = &last
		}
		out = append(out, v)
	}
	if err := managed.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// The caller retains the random enrollment token before making this request.
// Only its digest is persisted here, preserving enrollment's existing secret handling.
func (c *Controller) bootstrapAppliance(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var v struct {
		RequestID       string `json:"request_id"`
		SiteName        string `json:"site_name"`
		EnrollmentToken string `json:"enrollment_token"`
	}
	if !decode(w, r, &v) {
		return
	}
	tokenBytes, tokenErr := hex.DecodeString(v.EnrollmentToken)
	if !nameValid(v.RequestID) || !nameValid(v.SiteName) || tokenErr != nil || len(tokenBytes) != 32 || v.EnrollmentToken != strings.ToLower(v.EnrollmentToken) {
		fail(w, 400, "site_name, stable request_id and random 64 lowercase hexadecimal enrollment_token required")
		return
	}
	v.SiteName = strings.TrimSpace(v.SiteName)
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	hash := digest(v.EnrollmentToken)
	var siteName, oldHash, siteID string
	err = tx.QueryRow("SELECT site_name,token_hash,site_id FROM appliance_bootstraps WHERE request_id=?", v.RequestID).Scan(&siteName, &oldHash, &siteID)
	status := 200
	if err == nil {
		if siteName != v.SiteName || oldHash != hash {
			fail(w, 409, "request_id already used for a different enrollment")
			return
		}
	} else if err == sql.ErrNoRows {
		var count int
		if tx.QueryRow("SELECT count(*) FROM tokens WHERE hash=?", hash).Scan(&count) != nil {
			fail(w, 500, "token lookup failed")
			return
		}
		if count != 0 {
			fail(w, 409, "enrollment token already exists")
			return
		}
		siteID = random()
		// The appliance host becomes the master of a cluster created at enrollment.
		if _, err = tx.Exec("INSERT INTO sites VALUES(?,?)", siteID, v.SiteName); err == nil {
			_, err = tx.Exec("INSERT INTO tokens(hash,site_id,host_id,expires) VALUES(?,?,?,?)", hash, siteID, "", time.Now().Add(10*time.Minute).Unix())
		}
		if err == nil {
			_, err = tx.Exec("INSERT INTO appliance_bootstraps VALUES(?,?,?,?)", v.RequestID, v.SiteName, hash, siteID)
		}
		if err == nil {
			err = c.audit(tx, user, requestCredential(r), "appliance.bootstrap", siteID)
		}
		if err != nil {
			fail(w, 500, "bootstrap storage failed")
			return
		}
		status = 201
	} else {
		fail(w, 500, "bootstrap lookup failed")
		return
	}
	var expires int64
	// Renew expiry without clearing a consumed token's CSR-bound response.
	if _, err = tx.Exec("UPDATE tokens SET expires=? WHERE hash=?", time.Now().Add(10*time.Minute).Unix(), hash); err != nil {
		fail(w, 500, "token renewal failed")
		return
	}
	if err = tx.QueryRow("SELECT expires FROM tokens WHERE hash=?", hash).Scan(&expires); err == sql.ErrNoRows {
		fail(w, 409, "bootstrap enrollment was revoked; enroll explicitly through recovery")
		return
	} else if err != nil {
		fail(w, 500, "token lookup failed")
		return
	}
	if tx.Commit() != nil {
		fail(w, 500, "bootstrap commit failed")
		return
	}
	write(w, status, map[string]any{"site_id": siteID, "expires_at": time.Unix(expires, 0).UTC()})
}
