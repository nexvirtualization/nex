// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/nexvirtualization/nex/internal/protocol"
	"slices"
	"time"
)

type observationReceipt struct {
	sample   time.Time
	received time.Time
}

// Called with mu held; wall-clock timestamps never refresh a repeated sample.
func (c *Controller) observationFreshness(key string) string {
	v, ok := c.observed[key]
	if !ok {
		return "unknown"
	}
	if time.Since(v.received) > c.cfg.StaleAfter {
		return "stale"
	}
	return "fresh"
}

func validTransferCounts(done, total, rate int64) bool {
	return done >= 0 && total >= 0 && rate >= 0 &&
		done <= 1<<50 && total <= 1<<50 && rate <= 1<<50 &&
		(total == 0 || done <= total)
}

func validateInventory(v *protocol.Inventory) error {
	if v == nil {
		return nil
	}
	if v.CPUCount < 0 || v.CPUCount > 65536 || len(v.CPUModels) > 256 || len(v.NICs) > 1024 || len(v.Disks) > 4096 || len(v.VMs) > 10000 || len(v.Checks) > 256 || len(v.Virtualization) > 1024 || len(v.Hostname) > 200 || len(v.CPUModel) > 4096 || len(v.OSVersion) > 4096 || len(v.AgentVersion) > 200 {
		return errors.New("inventory limits exceeded")
	}
	for _, model := range v.CPUModels {
		if !protocol.ValidCPUModel(model) {
			return errors.New("invalid CPU model")
		}
	}
	if b := v.CPUBaseline; b != nil {
		if len(b.Error) > 4096 || len(b.Model) > 64 || len(b.Machine) > 64 || protocol.ValidateCPUFeatures(b.Model, b.Features) != nil || protocol.ValidateCPUVendor(b.Model, b.VendorID) != nil || b.MemberCount < 0 || b.MemberCount > 64 || len(b.ExcludedMembers) > 64 {
			return errors.New("invalid CPU baseline limits")
		}
		if b.Error == "" && (!protocol.ValidCPUModel(b.Model) || len(b.Features) == 0 || protocol.ValidateCPUFeatures(b.Model, b.Features) != nil || b.Generation == 0 || b.MemberCount == 0 || b.ObservedAt.IsZero() || (b.Machine != "q35" && b.Machine != "pc")) {
			return errors.New("invalid CPU baseline")
		}
	}
	names := map[string]bool{}
	for _, check := range v.Checks {
		if !nameValid(check.Name) || names[check.Name] || len(check.Error) > 4096 {
			return errors.New("invalid or duplicate health check")
		}
		names[check.Name] = true
		switch check.Status {
		case "healthy", "degraded", "failed", "unknown", "unsupported":
		default:
			return errors.New("invalid health status")
		}
	}
	for _, nic := range v.NICs {
		if !nameValid(nic.Name) || len(nic.Addresses) > 128 || len(nic.Kind) > 20 || len(nic.Master) > 200 || len(nic.Parent) > 200 {
			return errors.New("invalid NIC")
		}
	}
	if m := v.Managed; m != nil {
		if m.ClusterConvergence != nil && m.ClusterConvergence.Valid() != nil {
			return errors.New("invalid cluster convergence observation")
		}
		if len(m.Storage) > 10000 || len(m.Networks) > 10000 || len(m.Media) > 10000 || len(m.VMs) > 10000 || len(m.RetainedOriginals) > 10000 || len(m.DetectedOS) > 10000 || len(m.ISODownloads) > 16 || len(m.DiskMigrations) > 1 || len(m.Outcomes) > 30000 || len(m.ClusterVMSnapshots) > 10000 || len(m.RecoveryReservations) > 10000 ||
			len(m.BackupRepositories) > 10000 || len(m.BackupPolicies) > 10000 || len(m.SnapshotPolicies) > 10000 || len(m.StorageInitializations) > 10000 {
			return errors.New("managed state limits exceeded")
		}
		if len(m.ClusterVMSnapshots) != 0 && !m.ClusterVMSnapshotsReported || len(m.RecoveryReservations) != 0 && !m.RecoveryReservationsReported ||
			len(m.BackupRepositories) != 0 && !m.BackupRepositoriesReported || len(m.BackupPolicies) != 0 && !m.BackupPoliciesReported ||
			len(m.SnapshotPolicies) != 0 && !m.SnapshotPoliciesReported {
			return errors.New("snapshot authority observation is incomplete")
		}
		seenSnapshots := map[string]bool{}
		for _, snapshot := range m.ClusterVMSnapshots {
			key := snapshot.VMID + "/" + snapshot.ID
			if snapshot.Valid() != nil || seenSnapshots[key] {
				return errors.New("invalid or duplicate snapshot descriptor")
			}
			seenSnapshots[key] = true
		}
		seenReservations := map[string]bool{}
		for _, reservation := range m.RecoveryReservations {
			if reservation.Valid() != nil || seenReservations[reservation.VMID] {
				return errors.New("invalid or duplicate snapshot reservation")
			}
			seenReservations[reservation.VMID] = true
		}
		seenRepos := map[string]bool{}
		for _, repo := range m.BackupRepositories {
			if repo.Valid() != nil || seenRepos[repo.ID] {
				return errors.New("invalid or duplicate backup repository")
			}
			seenRepos[repo.ID] = true
		}
		seenPolicies := map[string]bool{}
		for _, policy := range m.BackupPolicies {
			if policy.Valid() != nil || seenPolicies[policy.ID] {
				return errors.New("invalid or duplicate backup policy")
			}
			seenPolicies[policy.ID] = true
		}
		seenSnapshotPolicies := map[string]bool{}
		for _, policy := range m.SnapshotPolicies {
			if policy.Valid() != nil || seenSnapshotPolicies[policy.ID] {
				return errors.New("invalid or duplicate snapshot policy")
			}
			seenSnapshotPolicies[policy.ID] = true
		}
		for id, os := range m.DetectedOS {
			if !applianceUUID(id) || os.Valid() != nil {
				return errors.New("invalid detected OS")
			}
		}
		for _, id := range m.RetainedOriginals {
			if !applianceUUID(id) {
				return errors.New("invalid retained originals VM")
			}
		}
		for _, p := range m.DiskMigrations {
			if !applianceUUID(p.VMID) || !nameValid(p.OperationID) || p.Phase != "copy" && p.Phase != "verify" ||
				p.ObservedAt.IsZero() || !validTransferCounts(p.DoneBytes, p.TotalBytes, p.BytesPerSecond) ||
				!slices.ContainsFunc(m.Outcomes, func(o protocol.ManagedOutcome) bool {
					return o.Kind == "vm-disk-migrate" && o.OperationID == p.OperationID && o.ID == p.VMID && o.Status == "queued"
				}) {
				return errors.New("invalid disk migration progress")
			}
		}
		downloads := map[string]bool{}
		for _, progress := range m.ISODownloads {
			if !nameValid(progress.OperationID) || downloads[progress.OperationID] ||
				!validTransferCounts(progress.ReceivedBytes, progress.TotalBytes, progress.BytesPerSecond) {
				return errors.New("invalid ISO download progress")
			}
			downloads[progress.OperationID] = true
		}
		initializations := map[string]bool{}
		for _, initialization := range m.StorageInitializations {
			if initialization.Valid() != nil || initializations[initialization.OperationID] {
				return errors.New("invalid or duplicate storage initialization")
			}
			initializations[initialization.OperationID] = true
		}
		var fields []string
		for _, s := range m.Storage {
			fields = append(fields, s.ID)
			// A detach tombstone intentionally retains only stable identity and
			// generation; it has no operator-visible registration name.
			if !s.Tombstone {
				fields = append(fields, s.Name)
			}
		}
		// A removal tombstone retains only stable identity and generation, exactly as a
		// storage detach does above; it has no operator-visible name.
		for _, n := range m.Networks {
			fields = append(fields, n.ID)
			if !n.Tombstone {
				fields = append(fields, n.Name)
			}
		}
		for _, md := range m.Media {
			fields = append(fields, md.ID, md.Name)
		}
		for _, vm := range m.VMs {
			fields = append(fields, vm.ID, vm.Name)
		}
		for _, f := range fields {
			if !nameValid(f) {
				return errors.New("invalid managed entry")
			}
		}
	}
	for _, disk := range v.Disks {
		if !nameValid(disk.Name) {
			return errors.New("invalid disk")
		}
	}
	for _, vm := range v.VMs {
		if !nameValid(vm.ID) || !nameValid(vm.Name) || len(vm.State) > 100 {
			return errors.New("invalid VM")
		}
		if g := vm.Guest; g != nil {
			if !slices.Contains([]string{"connected", "unresponsive", "disconnected", "no-channel"}, g.Agent) ||
				!slices.Contains([]string{"ready", "waiting", "no-channel"}, g.Clipboard) ||
				// An empty media observation is a Core that does not read the CD drive.
				!slices.Contains([]string{"", protocol.MediaLoaded, protocol.MediaEmpty, protocol.MediaNoDrive}, g.Media) ||
				len(g.OS) > 4096 || len(g.OSID) > 200 || len(g.Hostname) > 200 || len(g.Addresses) > 32 {
				return errors.New("invalid VM")
			}
			for _, a := range g.Addresses {
				if len(a.Interface) > 200 || len(a.Address) > 100 {
					return errors.New("invalid VM")
				}
			}
		}
		if u := vm.Usage; u != nil {
			// A rate needs a window, but the host can report a gap without a rate.
			// Match the host's five-minute window limit and CPU clamp so sampling
			// arithmetic cannot invalidate an entire inventory report.
			if u.ObservedAt.IsZero() || u.SampleWindowMS > 300000 ||
				(u.CPUPercent != nil && (u.SampleWindowMS == 0 || *u.CPUPercent > 1000)) {
				return errors.New("invalid VM")
			}
		}
	}
	return nil
}
func mergeInventory(old, incoming *protocol.Inventory) *protocol.Inventory {
	if old == nil {
		return incoming
	}
	out := *old
	if !incoming.ObservedAt.IsZero() && !incoming.ObservedAt.Equal(old.ObservedAt) {
		out = *incoming
	}
	previous := map[string]protocol.Check{}
	next := map[string]protocol.Check{}
	for _, check := range old.Checks {
		previous[check.Name] = check
	}
	for _, check := range incoming.Checks {
		next[check.Name] = check
	}
	newer := func(name string) bool {
		n, ok := next[name]
		o, exists := previous[name]
		return ok && !n.ObservedAt.IsZero() && (!exists || !n.ObservedAt.Equal(o.ObservedAt))
	}
	// Independent CPU probe failure must clear its observation even when base inventory stalls.
	out.CPUModels = incoming.CPUModels
	out.CPUBaseline = incoming.CPUBaseline
	out.Managed = incoming.Managed
	// The host reports its management-network record on every heartbeat, deadline included.
	// A stalled base observation must not freeze a running rollback countdown.
	out.ManagementNetwork = incoming.ManagementNetwork
	// The image update record changes between base observations (download progress, a boot verdict):
	// show the host's latest report, and none once the host stops reporting it.
	out.Image = incoming.Image
	out.VMs = old.VMs
	if newer("libvirt") {
		out.VMs = incoming.VMs
	}
	disks := []protocol.Disk{}
	for _, disk := range old.Disks {
		kind := "block-disks"
		if disk.AvailableBytes != nil {
			kind = "disk"
		}
		if !newer(kind) {
			disks = append(disks, disk)
		}
	}
	for _, disk := range incoming.Disks {
		kind := "block-disks"
		if disk.AvailableBytes != nil {
			kind = "disk"
		}
		if newer(kind) {
			disks = append(disks, disk)
		}
	}
	out.Disks = disks
	// A host reports its full current check set on each heartbeat. Drop checks the host
	// stopped emitting (e.g. master-only checks after joining a cluster, or a cleared
	// management-network rollback) so they do not linger and age into stale host alerts.
	var checks []protocol.Check
	if len(incoming.Checks) == 0 {
		checks = append([]protocol.Check(nil), old.Checks...)
	} else {
		checks = make([]protocol.Check, 0, len(incoming.Checks))
		for _, check := range incoming.Checks {
			if prev, ok := previous[check.Name]; ok && check.ObservedAt.Equal(prev.ObservedAt) && check.Status == "healthy" {
				checks = append(checks, prev)
			} else {
				checks = append(checks, check)
			}
		}
	}
	out.Checks = checks
	return &out
}

type pendingHealth struct {
	status, detail string
	since          time.Time
}

func (c *Controller) monitorHealth() {
	defer close(c.stopped)
	ticker := time.NewTicker(max(c.cfg.AlertDebounce/4, time.Millisecond))
	defer ticker.Stop()
	pending := map[string]pendingHealth{}
	for {
		select {
		case <-c.stop:
			return
		case <-ticker.C:
			c.healthTick(pending)
		}
	}
}
func (c *Controller) healthTick(pending map[string]pendingHealth) {
	// The scrub's own timer dies with the process, and a Controller restarted inside an
	// invitation's lifetime finds the row still young. This sweep is what bounds how long an
	// uncollected invitation can sit in a stored command when no cluster route is ever called.
	c.mu.Lock()
	due := time.Since(c.joinScrubbed) >= clusterJoinScrubInterval
	if due {
		c.joinScrubbed = time.Now()
	}
	c.mu.Unlock()
	if due {
		c.scrubClusterJoinInvitations()
	}
	// json_valid keeps one host's unreadable row from failing the query for every host.
	rows, err := c.db.Query("SELECT id,revoked,CASE WHEN json_valid(inventory) THEN json_extract(inventory,'$.checks') END FROM active_cluster_hosts")
	if err != nil {
		return
	}
	current := map[string]pendingHealth{}
	for rows.Next() {
		var id string
		var revoked bool
		var raw sql.NullString
		if rows.Scan(&id, &revoked, &raw) != nil {
			rows.Close()
			return
		}
		var checks []protocol.Check
		if raw.Valid && !revoked && json.Unmarshal([]byte(raw.String), &checks) != nil {
			checks = nil
		}
		c.mu.Lock()
		connection := "stale"
		if seen, ok := c.seen[id]; ok && time.Since(seen) <= c.cfg.StaleAfter {
			connection = "healthy"
		}
		if revoked {
			connection = "revoked"
		}
		current[id+"/connection"] = pendingHealth{status: connection, detail: "Management connection " + connection}
		// A host that stopped reporting turns every check stale at once. Its connection
		// is the one event; its checks speak again when it reports.
		if connection != "healthy" {
			checks = nil
		}
		for _, check := range checks {
			status := check.Status
			freshness := c.observationFreshness(id + "/" + check.Name)
			if freshness != "fresh" {
				status = freshness
			}
			current[id+"/"+check.Name] = pendingHealth{status: status, detail: check.Error}
		}
		c.mu.Unlock()
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return
	}
	now := time.Now()
	for key, state := range current {
		p, ok := pending[key]
		if !ok || p.status != state.status || p.detail != state.detail {
			state.since = now
			pending[key] = state
			continue
		}
		if now.Sub(p.since) < c.cfg.AlertDebounce {
			continue
		}
		tx, err := c.db.Begin()
		if err != nil {
			continue
		}
		var status, detail string
		err = tx.QueryRow("SELECT status,detail FROM health_states WHERE resource_id=?", key).Scan(&status, &detail)
		if err != nil && err != sql.ErrNoRows {
			tx.Rollback()
			continue
		}
		if err == nil && status == p.status && detail == p.detail {
			tx.Rollback()
			continue
		}
		_, err = tx.Exec("INSERT INTO health_states VALUES(?,?,?) ON CONFLICT(resource_id) DO UPDATE SET status=excluded.status,detail=excluded.detail", key, p.status, p.detail)
		if err == nil {
			_, err = tx.Exec("INSERT INTO audit(actor,action,resource_id,created_at,detail) VALUES(?,?,?,?,?)", "monitor", "health."+p.status, key, stamp(), p.detail)
		}
		if err != nil {
			tx.Rollback()
		} else {
			tx.Commit()
		}
	}
	for key := range pending {
		if _, ok := current[key]; !ok {
			delete(pending, key)
		}
	}
}
