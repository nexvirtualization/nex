// SPDX-License-Identifier: AGPL-3.0-only
package demo

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func (s *Server) readAPI(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/v1/") {
		fail(w, 404, "demo API route not found")
		return
	}
	resource := strings.TrimPrefix(r.URL.Path, "/api/v1/")
	parts := strings.Split(resource, "/")
	if len(parts) == 1 {
		if items, ok := s.fixtures.lists[resource]; ok {
			filtered := make([]row, 0, len(items))
			for _, item := range items {
				if resource == "hosts" {
					if q := r.URL.Query().Get("id"); q != "" && item["id"] != q {
						continue
					}
				}
				if q := r.URL.Query().Get("cluster_id"); q != "" && item["cluster_id"] != q {
					continue
				}
				if q := r.URL.Query().Get("host_id"); q != "" && item["host_id"] != q {
					continue
				}
				if q := r.URL.Query().Get("site_id"); q != "" && item["site_id"] != q {
					continue
				}
				filtered = append(filtered, item)
			}
			reply(w, 200, filtered)
			return
		}
		switch resource {
		case "state":
			s.stateSummary(w, r)
			return
		case "events":
			s.eventsStream(w, r)
			return
		case "version":
			reply(w, 200, row{"version": "simulated", "product": "Nex demo", "simulated": true})
			return
		}
	}
	if resource == "controller/version" {
		reply(w, 200, row{"version": "simulated"})
		return
	}
	// The demo account has full access and no account editor to fill, so it lists no catalogue.
	if resource == "permissions" {
		reply(w, 200, []row{})
		return
	}
	if len(parts) >= 2 && (parts[0] == "hosts" || parts[0] == "vms") {
		item := find(s.fixtures.lists[parts[0]], parts[1])
		if item == nil {
			fail(w, 404, "resource not found")
			return
		}
		if len(parts) == 2 {
			reply(w, 200, item)
			return
		}
		if parts[0] == "hosts" && len(parts) >= 4 && parts[2] == "apps" {
			s.hostApps(w, r, item, parts[3:])
			return
		}
		if len(parts) == 3 {
			switch parts[2] {
			case "stats":
				s.stats(w, r, parts[0], item)
				return
			case "snapshots":
				if parts[0] == "vms" {
					reply(w, 200, s.fixtures.snapshots[parts[1]])
					return
				}
			case "hardware":
				if parts[0] == "hosts" {
					reply(w, 200, s.hardware(item))
					return
				}
			case "network":
				if parts[0] == "hosts" {
					reply(w, 200, row{"host_id": item["id"], "hostname": item["hostname"], "connection": "fresh", "state": "none", "management_network": nil, "nics": item["inventory"].(row)["nics"], "check": row{"name": "management-network", "status": "healthy", "detail": "Fictional management network"}})
					return
				}
			case "updates":
				if parts[0] == "hosts" {
					reply(w, 200, row{"host_id": item["id"], "connection": item["connection"], "supported": false})
					return
				}
			}
		}
	}
	if len(parts) >= 2 && parts[0] == "clusters" {
		cluster := parts[1]
		if find(s.fixtures.lists["clusters"], cluster) == nil {
			fail(w, 404, "cluster not found")
			return
		}
		if len(parts) == 2 {
			reply(w, 200, find(s.fixtures.lists["clusters"], cluster))
			return
		}
		if parts[2] == "apps" {
			s.appsRead(w, r, cluster, parts[3:])
			return
		}
		if len(parts) == 3 {
			switch parts[2] {
			case "members":
				reply(w, 200, s.fixtures.members[cluster])
				return
			case "ha":
				reply(w, 200, s.fixtures.ha[cluster])
				return
			case "recovery":
				reply(w, 200, s.fixtures.recovery[cluster])
				return
			case "updates":
				// The demo Core does not run cluster update rollouts.
				reply(w, 200, row{"cluster_id": cluster, "connection": "fresh", "supported": false})
				return
			case "join-candidates":
				reply(w, 200, row{"candidates": []row{}})
				return
			case "backup-repositories":
				reply(w, 200, s.fixtures.backups[cluster])
				return
			case "backup-policies":
				reply(w, 200, s.fixtures.policies[cluster])
				return
			case "snapshot-policies":
				reply(w, 200, []row{})
				return
			case "backup-catalog":
				s.backupPage(w, r, cluster, true)
				return
			case "protection-summary":
				if r.URL.RawQuery != "" {
					fail(w, 400, "unexpected query")
					return
				}
				vms, apps := row{}, row{}
				for _, run := range s.fixtures.runs[cluster] {
					id, _ := run["vm_id"].(string)
					group := vms
					if app, ok := run["app_id"].(string); ok {
						group, id = apps, app
					}
					switch run["kind"] {
					case "backup-now", "backup-scheduled", "backup-policy-run-now", "app-backup-now":
					default:
						continue
					}
					if id != "" && group[id] == nil {
						group[id] = row{"result": run["status"], "time": run["updated_at"]}
					}
				}
				reply(w, 200, row{"cluster_id": cluster, "vms": vms, "apps": apps})
				return
			case "backup-runs":
				s.backupPage(w, r, cluster, false)
				return
			case "backup-workloads", "backup-activity":
				s.backupSummary(w, r, cluster, parts[2] == "backup-activity")
				return
			}
		}
		if len(parts) == 5 && parts[2] == "backup-repositories" && parts[4] == "orphans" {
			if find(s.fixtures.backups[cluster], parts[3]) == nil {
				fail(w, 404, "repository not found")
				return
			}
			reply(w, 200, row{"repository_id": parts[3], "groups": []row{}, "warnings": []string{"Simulated inventory; no backup files exist."}})
			return
		}
		if len(parts) == 5 && parts[2] == "backup-repositories" && parts[4] == "files" {
			repo := find(s.fixtures.backups[cluster], parts[3])
			if repo == nil {
				fail(w, 404, "repository not found")
				return
			}
			path := r.URL.Query().Get("path")
			if !protocol.ValidBackupExplorerPath(path) {
				fail(w, 400, "invalid repository path")
				return
			}
			kind, _ := repo["kind"].(string)
			page := protocol.BackupFilesPage{RepositoryID: parts[3], Path: path, Kind: kind, Entries: []protocol.BackupFileEntry{}}
			if r.URL.Query().Get("read") == "1" {
				page.Withheld = "Fictional inventory has no backup file contents."
			}
			reply(w, 200, page)
			return
		}
	}
	fail(w, 404, "demo API route not found")
}

func (s *Server) stateSummary(w http.ResponseWriter, r *http.Request) {
	opLimit := 50
	if raw := r.URL.Query().Get("operations_limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 1000 {
			fail(w, 400, "operations_limit must be 0 to 1000")
			return
		}
		opLimit = n
	}
	ops := []row{}
	if opLimit > 0 {
		all := s.fixtures.lists["operations"]
		hasMore := len(all) > opLimit
		ops = all[:min(opLimit, len(all))]
		w.Header().Set("X-Operations-Has-More", strconv.FormatBool(hasMore))
	}
	reply(w, 200, row{
		"sites":      s.fixtures.lists["sites"],
		"clusters":   s.fixtures.lists["clusters"],
		"hosts":      s.fixtures.lists["hosts"],
		"vms":        s.fixtures.lists["vms"],
		"storage":    s.fixtures.lists["storage"],
		"networks":   s.fixtures.lists["networks"],
		"media":      s.fixtures.lists["media"],
		"operations": ops,
	})
}

func (s *Server) eventsStream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	w.WriteHeader(200)
	if _, err := fmt.Fprint(w, "event: ready\ndata: {\"version\":1}\n\n"); err != nil {
		return
	}
	_ = rc.Flush()
	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.stop:
			return
		case <-keepalive.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			_ = rc.Flush()
		}
	}
}

func (s *Server) backupPage(w http.ResponseWriter, r *http.Request, cluster string, catalog bool) {
	q := r.URL.Query()
	allowed := map[string]bool{"vm_id": true, "app_id": true, "repository_id": true, "search": true, "cursor": true, "generation": true, "limit": true, "restore_test": catalog, "recovery_point_id": !catalog, "policy_id": !catalog, "status": !catalog}
	for key, values := range q {
		if !allowed[key] || len(values) != 1 {
			fail(w, 400, "invalid backup query")
			return
		}
	}
	if !slices.Contains([]string{"", protocol.BackupRestoreTestPassed, protocol.BackupRestoreTestFailed, "untested"}, q.Get("restore_test")) {
		fail(w, 400, "invalid backup query")
		return
	}
	if generation := q.Get("generation"); generation != "" && generation != s.fixtures.generation {
		fail(w, 409, "Demo inventory generation changed; reload the first page.")
		return
	}
	all := s.fixtures.runs[cluster]
	var points []protocol.BackupRecoveryPoint
	if catalog {
		all = s.fixtures.points[cluster]
		decodeRows(all, &points)
		protocol.ApplyBackupRestoreTests(points, s.demoRuns(cluster))
	}
	items := make([]row, 0, len(all))
	for i, item := range all {
		vmKey, appKey := "vm_id", "app_id"
		if catalog {
			vmKey, appKey = "source_vm_id", "source_app_id"
			test := points[i].RestoreTest
			untested := test == nil || test.Status == protocol.BackupRestoreTestPending
			if want := q.Get("restore_test"); want == "untested" && !untested || want != "" && want != "untested" && (untested || test.Status != want) {
				continue
			}
			if test != nil || points[i].RestoreTestedAt != nil {
				copied := row{}
				if test != nil {
					copied["restore_test"] = test
				}
				if at := points[i].RestoreTestedAt; at != nil {
					copied["restore_tested_at"] = at
				}
				for key, value := range item {
					copied[key] = value
				}
				item = copied
			}
		}
		if value := q.Get("vm_id"); value != "" && item[vmKey] != value {
			continue
		}
		if value := q.Get("app_id"); value != "" && item[appKey] != value {
			continue
		}
		match := true
		for _, key := range []string{"repository_id", "recovery_point_id", "policy_id", "status"} {
			if value := q.Get(key); value != "" && item[key] != value {
				match = false
			}
		}
		if !match {
			continue
		}
		if search := strings.ToLower(q.Get("search")); search != "" {
			text := fmt.Sprint(item["id"], " ", item["source_vm_name"], " ", item[vmKey], " ", item["source_app_name"], " ", item["source_app_id"])
			if !strings.Contains(strings.ToLower(text), search) {
				continue
			}
		}
		items = append(items, item)
	}
	dateKey := "updated_at"
	if catalog {
		dateKey = "captured_at"
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i][dateKey].(string) > items[j][dateKey].(string) })
	limit := 20
	if value := q.Get("limit"); value != "" {
		var err error
		limit, err = strconv.Atoi(value)
		if err != nil || limit < 1 || limit > 100 {
			fail(w, 400, "limit must be 1 through 100")
			return
		}
	}
	// Bind cursors to the generation, cluster, endpoint and filters. They cannot silently
	// continue another VM/repository's page after a filter change.
	bindingQuery := url.Values{}
	for key, values := range q {
		if key != "cursor" && key != "generation" {
			bindingQuery[key] = values
		}
	}
	binding := fmt.Sprintf("%x", sha256.Sum256([]byte(r.URL.Path+"?"+bindingQuery.Encode()+s.fixtures.generation)))
	start := 0
	if cursor := q.Get("cursor"); cursor != "" {
		data, err := base64.RawURLEncoding.DecodeString(cursor)
		offset, signature, ok := strings.Cut(string(data), ":")
		if err != nil || !ok || signature != s.sign(binding+":"+offset) {
			fail(w, 400, "invalid cursor for this query")
			return
		}
		start, err = strconv.Atoi(offset)
		if err != nil || start < 0 || start > len(items) {
			fail(w, 400, "invalid cursor offset")
			return
		}
	}
	end := min(start+limit, len(items))
	out := row{"items": items[start:end], "generation": s.fixtures.generation, "total": len(items)}
	if end < len(items) {
		offset := strconv.Itoa(end)
		out["next_cursor"] = base64.RawURLEncoding.EncodeToString([]byte(offset + ":" + s.sign(binding+":"+offset)))
	}
	if catalog {
		times := []string{}
		for _, item := range items {
			times = append(times, item["captured_at"].(string))
		}
		out["own_total"] = len(times)
		out["own_backup_times"] = times
		listings := []row{}
		for _, repo := range s.fixtures.backups[cluster] {
			listings = append(listings, row{"repository_id": repo["id"], "listed_at": repo["updated_at"]})
		}
		out["listings"] = listings
	} else {
		attention := 0
		for _, item := range items {
			if item["status"] == "failed" || item["status"] == "needs_attention" || item["status"] == "missed" {
				attention++
			}
			if out["last_backup_run"] == nil && strings.HasPrefix(item["kind"].(string), "backup-") {
				out["last_backup_run"] = row{"status": item["status"], "updated_at": item["updated_at"]}
			}
		}
		out["attention_count"] = attention
	}
	reply(w, 200, out)
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request, kind string, item row) {
	ranges := map[string]struct{ step, count int }{"live": {1, 120}, "10m": {5, 120}, "24h": {60, 1440}, "30d": {3600, 720}, "1y": {86400, 365}}
	span := r.URL.Query().Get("range")
	if span == "" {
		span = "10m"
	}
	tier, ok := ranges[span]
	if !ok {
		fail(w, 400, "unsupported stats range")
		return
	}
	object := "host"
	hostID := item["id"]
	memory := float64(128 * GiB)
	cpuCount := 0
	cpuKey, cpuLabel := "cpu.core.", "Core "
	if kind == "vms" {
		object = "vm"
		hostID = item["host_id"]
		memory = float64(item["spec"].(row)["memory"].(row)["size_mib"].(int)) * 1024 * 1024
		cpuCount = item["spec"].(row)["cpu"].(row)["count"].(int)
		cpuKey, cpuLabel = "cpu.vcpu.", "vCPU "
	}
	if object == "host" {
		cpuCount = item["inventory"].(row)["cpu_count"].(int)
	}
	series := []row{}
	add := func(key, group, label, unit string, base float64) {
		values := make([]any, tier.count)
		for i := range tier.count {
			if object == "vm" && item["state"] != "running" {
				values[i] = nil
			} else {
				values[i] = base * (1 + 0.12*math.Sin(float64(i)/11) + 0.03*math.Cos(float64(i)/3))
			}
		}
		if key == "memory.total" {
			for i := range values {
				values[i] = memory
			}
		}
		series = append(series, row{"key": key, "group": group, "label": label, "unit": unit, "values": values})
	}
	add("cpu.total", "cpu", "CPU total", "percent", 28)
	for cpu := range cpuCount {
		add(cpuKey+strconv.Itoa(cpu), "cpu", cpuLabel+strconv.Itoa(cpu), "percent", 28)
	}
	add("memory.used", "memory", "Memory used", "bytes", memory*0.46)
	add("memory.total", "memory", "Memory capacity", "bytes", memory)
	add("net.eno1.rx", "network", "Network received", "bytes_per_second", 4e6)
	add("net.eno1.tx", "network", "Network transmitted", "bytes_per_second", 2e6)
	add("disk.vda.read_bytes", "disk", "Disk reads", "bytes_per_second", 8e6)
	add("disk.vda.write_bytes", "disk", "Disk writes", "bytes_per_second", 3e6)
	if object == "host" {
		add("load.1", "load", "1 minute load", "load", 3.2)
		add("temperature.cpu", "temperature", "CPU package", "celsius", 47)
	}
	now := s.now().UTC().Truncate(time.Duration(tier.step) * time.Second)
	reply(w, 200, row{"object": object, "id": item["id"], "host_id": hostID, "range": span, "step_seconds": tier.step, "start": now.Add(-time.Duration(tier.count-1) * time.Duration(tier.step) * time.Second), "series": series})
}

func (s *Server) hardware(host row) row {
	return row{"host_id": host["id"], "observed_at": s.now().UTC(), "system": row{"vendor": "Fictional Systems", "model": "Demo rack server", "serial": "SIMULATED-" + host["id"].(string), "board_vendor": "Fictional Systems", "board_name": "Demo mainboard", "bios_vendor": "Example Firmware", "bios_version": "simulated-1.0", "bios_date": "2026-01-01"}, "cpu": row{"model": "AMD EPYC 7313P", "sockets": 1, "cores": 16, "threads": 32, "iommu": true}, "memory": row{"total_bytes": 128 * GiB, "modules": []row{{"slot": "DIMM A1", "size_bytes": 64 * GiB, "type": "DDR4", "speed_mts": 3200}, {"slot": "DIMM B1", "size_bytes": 64 * GiB, "type": "DDR4", "speed_mts": 3200}}}, "disks": row{"devices": []row{{"name": "nvme0n1", "model": "Fictional NVMe", "serial": "SIMULATED-A", "size_bytes": 2 * 1024 * GiB, "rotational": false, "transport": "nvme"}, {"name": "nvme1n1", "model": "Fictional NVMe", "serial": "SIMULATED-B", "size_bytes": 2 * 1024 * GiB, "rotational": false, "transport": "nvme"}}}, "pci": row{"devices": s.demoPCI(host)}, "sensors": row{"temperatures": []row{{"key": "temperature.cpu", "chip": "simulated", "label": "CPU package", "max_celsius": 85, "crit_celsius": 95}}}, "md_arrays": row{"arrays": []row{}}}
}

// demoPCI lists fictional PCI functions the way Core reports them: what can be given to a VM, and why not.
func (s *Server) demoPCI(host row) []row {
	held := map[string]any{}
	for _, vm := range s.fixtures.lists["vms"] {
		if spec, ok := vm["spec"].(row); ok && vm["host_id"] == host["id"] {
			if devices, ok := spec["devices"].([]row); ok {
				for _, d := range devices {
					held[d["address"].(string)] = vm["id"]
				}
			}
		}
	}
	device := func(address, class, classID, vendor, vendorID, name, deviceID, driver string, group int, bundle []string, blocker string) row {
		d := row{"address": address, "class": class, "class_id": classID, "vendor": vendor, "vendor_id": vendorID, "device": name, "device_id": deviceID, "iommu_group": group, "assignable": blocker == ""}
		if driver != "" {
			d["driver"] = driver
		}
		if blocker != "" {
			d["blocker"] = blocker
		} else {
			d["bundle"] = bundle
		}
		if vm, ok := held[address]; ok {
			d["assigned_vm_id"] = vm
		}
		return d
	}
	gpu := []string{"0000:01:00.0", "0000:01:00.1"}
	return []row{
		device("0000:00:1c.0", "PCI bridge", "0604", "Fictional Devices", "f000", "Demo root port", "0010", "pcieport", 7, nil, "bridges stay with the host"),
		device("0000:01:00.0", "VGA compatible controller", "0300", "Fictional Graphics", "f001", "Demo GPU", "0001", "", 14, gpu, ""),
		device("0000:01:00.1", "Audio device", "0403", "Fictional Graphics", "f001", "Demo GPU audio", "0002", "", 14, gpu, ""),
		device("0000:03:00.0", "Ethernet controller", "0200", "Fictional Devices", "f000", "Demo 10GbE", "0020", "ixgbe", 21, nil, "the host uses this network adapter"),
		device("0000:04:00.0", "Ethernet controller", "0200", "Fictional Devices", "f000", "Demo 1GbE (spare)", "0021", "igb", 22, []string{"0000:04:00.0"}, ""),
		device("0000:05:00.0", "VGA compatible controller", "0300", "Fictional Devices", "f000", "Demo BMC display", "0030", "ast", 23, nil, "this is the display the host boots with"),
		device("0000:06:00.0", "Non-Volatile memory controller", "0108", "Fictional Storage", "f002", "Demo NVMe (system)", "0040", "nvme", 24, nil, "the host uses disks behind this controller"),
		device("0000:07:00.0", "Non-Volatile memory controller", "0108", "Fictional Storage", "f002", "Demo NVMe (spare)", "0041", "nvme", 25, []string{"0000:07:00.0"}, ""),
	}
}

// demoRuns is the cluster's fictional run history as Core's records; a fixture run without a
// start time started when it last changed.
func (s *Server) demoRuns(cluster string) []protocol.BackupRun {
	var runs []protocol.BackupRun
	decodeRows(s.fixtures.runs[cluster], &runs)
	for i := range runs {
		if runs[i].CreatedAt.IsZero() {
			runs[i].CreatedAt = runs[i].UpdatedAt
		}
	}
	return runs
}

// decodeRows reads fixture rows as the protocol records they stand for.
func decodeRows(rows []row, into any) {
	b, _ := json.Marshal(rows)
	_ = json.Unmarshal(b, into)
}

// backupSummary answers the Backups page's workload summary, or its activity, with the same
// rules Core uses, from the fictional VMs, applications, policies, runs and points.
func (s *Server) backupSummary(w http.ResponseWriter, r *http.Request, cluster string, activity bool) {
	query, err := protocol.ParseBackupWorkloadQuery(r.URL.Query(), activity)
	if err != nil {
		fail(w, 400, "invalid backup summary query")
		return
	}
	src := protocol.BackupWorkloadSource{Runs: s.demoRuns(cluster)}
	decodeRows(s.fixtures.policies[cluster], &src.Policies)
	decodeRows(s.fixtures.points[cluster], &src.Points)
	for _, vm := range s.fixtures.lists["vms"] {
		if vm["cluster_id"] != cluster {
			continue
		}
		detected, _ := vm["detected_os"].(row)
		os, _ := detected["os_id"].(string)
		src.Workloads = append(src.Workloads, protocol.BackupWorkload{State: vm["state"].(string),
			BackupWorkloadRef: protocol.BackupWorkloadRef{Kind: protocol.BackupWorkloadVM, ID: vm["id"].(string), Name: vm["name"].(string), OSID: os}})
	}
	for _, app := range s.fixtures.apps.views[cluster].Applications {
		src.Workloads = append(src.Workloads, protocol.BackupWorkload{State: app.Application.Desired,
			BackupWorkloadRef: protocol.BackupWorkloadRef{Kind: protocol.BackupWorkloadApp, ID: app.Application.ID, Name: app.Application.Settings.Name}})
	}
	if activity {
		reply(w, 200, protocol.BackupActivityFor(src, query, time.Now()))
		return
	}
	page := protocol.BackupWorkloads(src, query)
	page.ObservedAt = time.Now().UTC()
	reply(w, 200, page)
}

// storageDiscover answers a Local or ZFS scan with fictional candidates, including what an import
// can attach: a filesystem that is not mounted and pools that are not imported, one of them last
// used by another system.
func (f *fixtures) storageDiscover(w http.ResponseWriter, r *http.Request) {
	var req protocol.StorageDiscoveryRequest
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || protocol.ValidateStorageDiscovery(req) != nil {
		fail(w, 400, "Check the storage scan.")
		return
	}
	host := find(f.lists["hosts"], req.HostID)
	if host == nil || host["cluster_id"] != req.ClusterID {
		fail(w, 404, "Host not found.")
		return
	}
	if req.Kind != protocol.StorageKindLocal && req.Kind != protocol.StorageKindZFS {
		fail(w, 403, "Read-only simulated demo: this storage scan is disabled.")
		return
	}
	out := protocol.StorageDiscoveryResult{RequestID: req.RequestID, ClusterID: req.ClusterID, HostID: req.HostID, Status: "succeeded", ObservedAt: time.Now().UTC()}
	if req.Kind == protocol.StorageKindLocal {
		out.Candidates = []protocol.StorageDiscoveryCandidate{
			{Kind: req.Kind, Path: "/srv/vmdata", Browsable: true, RecoveryRecord: true},
			{Kind: req.Kind, Path: "/srv/scratch", Browsable: true},
		}
		if req.Import {
			out.Candidates = append(out.Candidates, protocol.StorageDiscoveryCandidate{Kind: req.Kind, Filesystem: &protocol.LocalFilesystem{UUID: "3f6c0b9e-1d2a-4c8e-9b7a-5e4d3c2b1a00", Type: "ext4", Label: "vmdata2", SizeBytes: 4 * 1024 * GiB}})
		}
	} else {
		out.Candidates = []protocol.StorageDiscoveryCandidate{
			{Kind: req.Kind, Source: protocol.StorageSource{ZFS: &protocol.ZFSStorageSource{Pool: "tank", Dataset: "tank/archive", MountPath: "/tank/archive"}}, Path: "/tank/archive", Browsable: true, RecoveryRecord: true},
		}
		if req.Import {
			out.Candidates = append(out.Candidates,
				protocol.StorageDiscoveryCandidate{Kind: req.Kind, ZFSPool: &protocol.ZFSImportablePool{Name: "nex-demo-pool", GUID: "1234567890123456789", State: "ONLINE", NexRepositoryID: "demo-pool"}},
				protocol.StorageDiscoveryCandidate{Kind: req.Kind, ZFSPool: &protocol.ZFSImportablePool{Name: "moved-pool", GUID: "9876543210987654321", State: "ONLINE", LastHostname: "old-node.example.test", Foreign: true}},
			)
		}
	}
	reply(w, 200, out)
}

// recoveryDiscover lists a cluster's recorded repositories, one of them a ZFS repository with a
// pool on each of two hosts, and the VMs their records name.
func (f *fixtures) recoveryDiscover(w http.ResponseWriter, r *http.Request, cluster string) {
	var plan protocol.RecoveryPlan
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(&plan) != nil || plan.ValidDiscovery() != nil {
		fail(w, 400, "Check the recovery discovery.")
		return
	}
	if find(f.lists["clusters"], cluster) == nil {
		fail(w, 404, "Cluster not found.")
		return
	}
	master, member := find(f.lists["hosts"], cluster+"-host-1"), find(f.lists["hosts"], cluster+"-host-2")
	written := time.Now().UTC().Add(-time.Hour)
	out := protocol.RecoveryDiscovery{CheckedAt: time.Now().UTC(), Repositories: []protocol.RecoveryRepository{
		{ID: cluster + "-nfs", Name: "Shared NFS", Kind: protocol.StorageKindNFS, HostID: master["id"].(string), HostName: master["hostname"].(string), Record: "ok", WrittenAt: &written, VMs: 1},
		{ID: cluster + "-zfs-member", Name: "Data pool", Kind: protocol.StorageKindZFS, HostID: member["id"].(string), HostName: member["hostname"].(string), Record: "ok", WrittenAt: &written, VMs: 1},
		{ID: cluster + "-zfs-member", Name: "Data pool", Kind: protocol.StorageKindZFS, HostID: master["id"].(string), HostName: master["hostname"].(string), Record: "missing", Detail: "this storage holds no recovery record, so no VM can be recovered from it"},
	}}
	vms := []protocol.RecoveryVM{
		{VMID: "demo-recovery-" + cluster + "-1", Name: "lost-web", FormerHost: "old-node.example.test", StorageIDs: []string{cluster + "-nfs"}, Status: "ready"},
		{VMID: "demo-recovery-" + cluster + "-2", Name: "lost-database", FormerHost: member["hostname"].(string), StorageIDs: []string{cluster + "-zfs-member"}, Status: "ready"},
	}
	for _, vm := range vms {
		if slices.Contains(plan.StorageIDs, vm.StorageIDs[0]) {
			out.VMs = append(out.VMs, vm)
		}
	}
	if out.VMs == nil {
		out.VMs = []protocol.RecoveryVM{}
	}
	reply(w, 200, row{"discovery": out})
}
