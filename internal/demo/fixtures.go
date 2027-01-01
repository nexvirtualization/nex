// SPDX-License-Identifier: AGPL-3.0-only
package demo

import (
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type row map[string]any

type fixtures struct {
	lists      map[string][]row
	members    map[string]row
	recovery   map[string]row
	ha         map[string]row
	backups    map[string][]row
	policies   map[string][]row
	points     map[string][]row
	runs       map[string][]row
	snapshots  map[string][]row
	apps       *demoApps
	generation string
}

const GiB = uint64(1024 * 1024 * 1024)

// The demo reports simulated current observations, rather than turning every
// storage access light stale thirty seconds after the process started.
type currentObservation struct{}

func (currentObservation) MarshalJSON() ([]byte, error) {
	return []byte(`"` + time.Now().UTC().Format(time.RFC3339) + `"`), nil
}

func newFixtures(now time.Time) *fixtures {
	f := &fixtures{lists: map[string][]row{}, members: map[string]row{}, recovery: map[string]row{}, ha: map[string]row{}, backups: map[string][]row{}, policies: map[string][]row{}, points: map[string][]row{}, runs: map[string][]row{}, snapshots: map[string][]row{}, generation: fmt.Sprintf("demo-%d", now.UnixNano())}
	for _, name := range []string{"sites", "clusters", "hosts", "vms", "storage", "networks", "bonds", "media", "operations", "audit"} {
		f.lists[name] = []row{}
	}
	stamp := func(hours int) any {
		if hours == 0 {
			return currentObservation{}
		}
		return now.Add(-time.Duration(hours) * time.Hour).Format(time.RFC3339)
	}
	f.lists["sites"] = []row{{"id": "site-harbor", "name": "Harbor · fictional"}, {"id": "site-meadow", "name": "Meadow · fictional"}}
	clusters := []struct {
		id, name, site, environment string
		hosts, vms                  int
	}{{"cluster-harbor", "Harbor production", "site-harbor", "production", 5, 20}, {"cluster-lab", "Harbor research", "site-harbor", "lab", 3, 12}, {"cluster-meadow", "Meadow edge", "site-meadow", "edge", 3, 12}}
	capabilities := []string{protocol.OperationsCapability, protocol.AppHardwareCapability, protocol.ImageUpdateCapability}
	vmNames := []string{"atlas-web", "atlas-database", "cedar-files", "maple-build", "willow-desktop", "aurora-lab", "birch-firewall", "meadow-api", "meadow-monitor", "juniper-archive"}
	osNames := []string{"Debian GNU/Linux 13", "Ubuntu 24.04 LTS", "Windows Server 2025", "Fedora Linux 43", "Windows 11", "FreeBSD 14.3", "Debian GNU/Linux 13", "Alpine Linux 3.22", "Ubuntu 24.04 LTS", "Rocky Linux 9"}
	osIDs := []string{"debian", "ubuntu", "mswindows", "fedora", "mswindows", "freebsd", "debian", "alpine", "ubuntu", "rocky"}
	workloadTags := [][]string{
		{"web", "frontend", "critical"},
		{"database", "postgresql", "critical"},
		{"windows", "files", "internal"},
		{"ci", "automation", "development"},
		{"desktop", "windows", "testing"},
		{"research", "bsd", "sandbox"},
		{"network", "security", "gateway"},
		{"api", "backend", "services"},
		{"monitoring", "metrics", "observability"},
		{"archive", "backup", "cold-storage"},
	}
	vmIndex := 0
	deviceHosts := map[string]bool{}
	for pi, cluster := range clusters {
		master := cluster.id + "-host-1"
		f.lists["clusters"] = append(f.lists["clusters"], row{"id": cluster.id, "name": cluster.name, "site_id": cluster.site, "master_host_id": master})
		hostIDs := []string{}
		members := []row{}
		for hi := range cluster.hosts {
			id := fmt.Sprintf("%s-host-%d", cluster.id, hi+1)
			hostIDs = append(hostIDs, id)
			name := fmt.Sprintf("%s-%02d.example.test", cluster.id, hi+1)
			mac := fmt.Sprintf("02:00:00:%02x:%02x:01", pi, hi)
			nics := []row{{"name": "eno1", "mac": mac, "kind": "physical", "addresses": []string{fmt.Sprintf("192.0.2.%d/24", 10+pi*10+hi)}, "state": "up", "speed_mbps": 10000}, {"name": "br-workloads", "mac": mac, "kind": "bridge", "addresses": []string{}, "state": "up"},
				{"name": "eno2", "mac": fmt.Sprintf("02:00:00:%02x:%02x:02", pi, hi), "kind": "physical", "master": "br0", "addresses": []string{}, "state": "up", "speed_mbps": 10000}, {"name": "br0", "mac": fmt.Sprintf("02:00:00:%02x:%02x:02", pi, hi), "kind": "bridge", "addresses": []string{}, "state": "up"}}
			inventory := row{"observed_at": stamp(0), "hostname": name, "cpu_model": "AMD EPYC 7313P", "cpu_count": 32, "cpu_models": []string{"EPYC-Milan", "host-model"}, "cpu_baseline": row{"model": "EPYC-Milan", "features": []row{}, "machine": "q35", "generation": 7, "member_count": cluster.hosts, "observed_at": stamp(0)}, "memory_bytes": 128 * GiB, "virtualization": []string{"kvm"}, "os_version": "Nex Core · simulated Debian 13", "agent_version": "demo", "nics": nics, "uptime_seconds": 12 * 86400, "disks": []row{{"name": "nvme0n1", "size_bytes": 2 * 1024 * GiB}, {"name": "nvme1n1", "size_bytes": 2 * 1024 * GiB}}, "checks": []row{{"name": "libvirt", "status": "healthy", "freshness": "fresh", "observed_at": stamp(0), "last_success": stamp(0)}, {"name": "cluster-storage-reconciliation", "status": "healthy", "freshness": "fresh", "observed_at": stamp(0)}}, "vms": []row{}, "managed": row{"iso_downloads": []row{}, "membership": row{"master_host_id": master}}}
			// Fixtures are built once per process, so the sample must outlive a long-running demo.
			inventory["current_usage"] = row{"observed_at": now, "valid_until": now.AddDate(1, 0, 0), "cpu_percent": float64(12 + hi), "memory_used_bytes": uint64(16+hi) * GiB}
			f.lists["hosts"] = append(f.lists["hosts"], row{"id": id, "cluster_id": cluster.id, "hostname": name, "revoked": false, "capabilities": capabilities, "connection": "fresh", "last_seen": stamp(0), "inventory": inventory})
			role := "member"
			if hi == 0 {
				role = "master"
			}
			members = append(members, row{"host_id": id, "name": name, "role": role, "status": "ready", "connection": "fresh", "maintenance": false, "joined_at": stamp(240), "checks": []row{{"name": "cluster-storage-reconciliation", "status": "healthy", "detail": "Simulated storage access verified"}, {"name": "cluster-network-reconciliation", "status": "healthy"}}, "access": row{"healthy": 4, "pending": 0, "failed": 0, "stale": 0}, "failures": []row{}, "guests": row{"known": true, "total": 0, "running": 0, "names": []string{}}, "replica": row{"generation": 7, "acknowledged_generation": 7, "verified": true, "state": "current", "received_at": stamp(0), "acknowledged_at": stamp(0)}})
			members[len(members)-1]["watchdog"] = row{"kind": "emulated", "device": "/dev/watchdog-demo", "driver": "fictional-demo", "timeout_seconds": 60, "nowayout": false, "in_use": false}
		}
		f.members[cluster.id] = row{"cluster_id": cluster.id, "cluster_name": cluster.name, "master_host_id": master, "master_connection": "fresh", "master_seen_at": stamp(0), "generation": 7, "authoritative": true, "authority": row{"generation": 7, "digest": fmt.Sprintf("%x", sha256.Sum256([]byte(cluster.id))), "observed_at": stamp(0)}, "members": members, "master_conflict": []string{}}
		sharedID := cluster.id + "-nfs"
		for si, kind := range []string{"local", "nfs", "zfs"} {
			id := cluster.id + "-" + kind
			access := []row{}
			eligible := []string{master}
			if kind == "nfs" {
				eligible = hostIDs
			}
			for _, host := range eligible {
				access = append(access, row{"repository_id": id, "host_id": host, "generation": 1, "identity": "fictional-" + id, "readable": true, "writable": true, "qemu_writable": true, "locking": true, "observed_at": stamp(0)})
			}
			source := row{}
			if kind == "nfs" {
				source["nfs"] = row{"server": "storage.example.test", "export": "/exports/" + cluster.id}
			}
			if kind == "zfs" {
				source["zfs"] = row{"pool": "tank", "dataset": cluster.id, "mount_path": "/tank/" + cluster.id}
			}
			accessInfo := row{"status": "healthy", "readable": true, "writable": true, "available_bytes": uint64(900+si*250) * GiB, "total_bytes": 2 * 1024 * GiB, "observed_at": stamp(0)}
			if kind == "zfs" {
				accessInfo["zfs_pool"] = row{"name": "tank", "state": "ONLINE", "status": "Fictional mirror is healthy", "devices": []row{{"name": "mirror-0", "state": "ONLINE"}, {"name": "nvme0n1", "parent": "mirror-0", "state": "ONLINE", "read_errors": "0", "write_errors": "0", "checksum_errors": "0"}, {"name": "nvme1n1", "parent": "mirror-0", "state": "ONLINE", "read_errors": "0", "write_errors": "0", "checksum_errors": "0"}}}
			}
			f.lists["storage"] = append(f.lists["storage"], row{"id": id, "cluster_id": cluster.id, "host_id": master, "name": cluster.name + " · " + kind, "operation_id": "demo-storage-" + id, "status": "succeeded", "kind": kind, "path": "/var/lib/nex/storage/" + id, "source": source, "generation": 1, "capabilities": row{"vm_disk": true, "iso": true, "thin": true, "thick": true, "shared": kind == "nfs", "eligible_host_ids": eligible}, "access": accessInfo, "member_access": access, "zfs_scope": "host", "zfs_provisioned": kind == "zfs"})
			// Every VM disk is on the NFS repository; the ZFS record is current and names none.
			if kind != "local" {
				recorded := 0
				if kind == "nfs" {
					recorded = cluster.vms
				}
				f.lists["storage"][len(f.lists["storage"])-1]["recovery_manifest"] = row{"written_at": stamp(1), "vms": recorded}
			}
			if kind == "zfs" {
				f.lists["storage"][len(f.lists["storage"])-1]["zfs_host_access"] = []row{{"host_id": master, "pool_guid": "fictional-tank-" + cluster.id, "dataset_guid": "fictional-dataset-" + cluster.id, "path": "/tank/" + cluster.id, "readable": true, "writable": true, "total_bytes": 2 * 1024 * GiB, "available_bytes": uint64(900+si*250) * GiB, "observed_at": stamp(0), "pool": accessInfo["zfs_pool"]}}
			}
		}
		for ni, label := range []string{"Workloads", "Services"} {
			id := fmt.Sprintf("%s-network-%d", cluster.id, ni+1)
			bridge := fmt.Sprintf("br-vlan%d", 110+ni)
			access := []row{}
			for _, host := range hostIDs {
				access = append(access, row{"network_id": id, "host_id": host, "generation": 1, "bridge": bridge, "uplink_present": true, "observed_at": stamp(0)})
			}
			f.lists["networks"] = append(f.lists["networks"], row{"id": id, "cluster_id": cluster.id, "host_id": master, "name": label, "operation_id": "demo-network-" + id, "status": "succeeded", "kind": "vlan", "source": bridge, "uplink": "eno1", "vlan": 110 + ni, "mtu": 1500, "generation": 1, "member_access": access})
		}
		// One shared network, over the bridge the first two research hosts already have.
		if cluster.id == "cluster-lab" {
			id := cluster.id + "-network-shared"
			bridges, access := []row{}, []row{}
			for _, host := range hostIDs[:2] {
				bridges = append(bridges, row{"host_id": host, "bridge": "br0"})
				access = append(access, row{"network_id": id, "host_id": host, "generation": 1, "bridge": "br0", "uplink_present": true, "observed_at": stamp(0)})
			}
			f.lists["networks"] = append(f.lists["networks"], row{"id": id, "cluster_id": cluster.id, "host_id": master, "name": "Lab LAN", "operation_id": "demo-network-" + id, "status": "succeeded", "kind": "shared", "source": "br0", "generation": 1, "bridges": bridges, "member_access": access})
		}
		for mi, label := range []string{"Debian 13 installer.iso", "Windows Server evaluation.iso", "VirtIO guest tools.iso"} {
			id := fmt.Sprintf("%s-media-%d", cluster.id, mi+1)
			digest := fmt.Sprintf("%x", sha256.Sum256([]byte("fictional:"+id)))
			f.lists["media"] = append(f.lists["media"], row{"id": id, "cluster_id": cluster.id, "host_id": master, "name": label, "file": "nex/iso/" + label, "operation_id": "demo-media-" + id, "status": "succeeded", "storage_id": sharedID, "size_bytes": uint64(mi+1) * GiB, "sha256": digest})
		}
		vmIDs := []string{}
		for vi := range cluster.vms {
			index := vmIndex
			template := index % len(vmNames)
			name := vmNames[template]
			if cycle := index / len(vmNames); cycle > 0 {
				name = fmt.Sprintf("%s-%02d", name, cycle+1)
			}
			tags := append([]string{"fictional", cluster.environment}, workloadTags[template]...)
			vmIndex++
			id := fmt.Sprintf("demo-vm-%02d", index+1)
			vmIDs = append(vmIDs, id)
			host := hostIDs[vi%len(hostIDs)]
			state := "running"
			if template == 4 || template == 9 {
				state = "shut off"
			}
			if template == 5 {
				state = "paused"
			}
			guestOS := "linux"
			if template == 2 || template == 4 {
				guestOS = "windows"
			}
			if template == 5 {
				guestOS = "other"
			}
			memory := 4096
			cpu := 2
			if template == 1 || template == 2 {
				memory = 16384
				cpu = 8
			}
			mac := fmt.Sprintf("02:00:00:10:00:%02x", index+1)
			spec := row{"revision": 3, "description": "Fictional " + name + " workload. No real infrastructure or data.", "guest_os": guestOS, "cpu": row{"count": cpu, "sockets": 1, "cores": cpu, "threads": 1, "model": "EPYC-Milan", "features": []row{}}, "memory": row{"mode": "dedicated", "size_mib": memory}, "disks": []row{{"storage_id": sharedID, "name": "system", "size_gib": 80 + template*20, "bus": "virtio", "thin": true, "boot_order": 1}}, "nics": []row{{"network_id": cluster.id + "-network-1", "model": "virtio", "mac": mac, "mtu": 1500}}, "boot": row{"firmware": "uefi", "machine": "q35", "media_boot_order": 0, "secure_boot": "on", "tpm": "none"}, "media_id": "", "drivers_media_id": "", "start_after_create": false, "autostart": template != 5, "tags": tags}
			// Other disks predate cache settings and report no mode.
			if cache := map[int]string{0: "none", 9: "writeback"}[template]; cache != "" {
				spec["disks"].([]row)[0]["cache"] = cache
			}
			if template == 4 && !deviceHosts[host] {
				spec["devices"] = []row{{"address": "0000:01:00.0", "vendor_id": "f001", "device_id": "0001", "name": "Fictional Graphics Demo GPU"}, {"address": "0000:01:00.1", "vendor_id": "f001", "device_id": "0002", "name": "Fictional Graphics Demo GPU audio"}}
				deviceHosts[host] = true
			}
			vm := row{"id": id, "cluster_id": cluster.id, "host_id": host, "name": name, "operation_id": "demo-create-" + id, "status": "succeeded", "state": state, "freshness": "fresh", "role": "", "protected": false, "spec": spec, "detected_os": row{"os": osNames[template], "os_id": osIDs[template], "observed_at": stamp(0)}, "usage": row{"observed_at": stamp(0), "sample_window_ms": 5000, "cpu_percent": 12 + template*3, "memory_assigned_bytes": uint64(memory) * 1024 * 1024, "memory_maximum_bytes": uint64(memory) * 1024 * 1024, "memory_host_bytes": uint64(memory) * 700 * 1024, "disk_used_bytes": uint64(15+template*5) * GiB, "disk_capacity_bytes": uint64(80+template*20) * GiB}}
			if state == "running" {
				vm["guest"] = row{"agent": "connected", "os": osNames[template], "os_id": osIDs[template], "hostname": name + ".example.test", "addresses": []row{{"interface": "eth0", "address": fmt.Sprintf("198.51.100.%d/24", index+20)}}, "clipboard": "no-channel", "resize": false, "media": "empty"}
			} else {
				vm["usage"].(row)["cpu_percent"] = nil
				vm["usage"].(row)["memory_host_bytes"] = nil
			}
			f.lists["vms"] = append(f.lists["vms"], vm)
			f.snapshots[id] = []row{{"id": "snapshot-" + id, "vm_id": id, "name": "Before maintenance · simulated", "description": "Fictional snapshot; cannot be restored or downloaded.", "created_at": stamp(48), "spec_revision": 2}}
			for _, h := range f.lists["hosts"] {
				if h["id"] == host {
					inv := h["inventory"].(row)
					inv["vms"] = append(inv["vms"].([]row), row{"id": id, "state": state})
				}
			}
			for _, m := range members {
				if m["host_id"] == host {
					guests := m["guests"].(row)
					guests["total"] = guests["total"].(int) + 1
					if state == "running" {
						guests["running"] = guests["running"].(int) + 1
					}
					guests["names"] = append(guests["names"].([]string), name)
				}
			}
		}
		f.recovery[cluster.id] = row{"cluster_id": cluster.id, "connection": "fresh"}
		clusterVMs := []row{}
		for _, vm := range f.lists["vms"] {
			if vm["cluster_id"] == cluster.id {
				clusterVMs = append(clusterVMs, vm)
			}
		}
		f.ha[cluster.id] = haReport(cluster.id, clusterVMs, hostIDs, now)
		f.backups[cluster.id] = []row{}
		for ri, kind := range []string{"nfs", "s3", "gdrive"} {
			id := fmt.Sprintf("%s-backup-%d", cluster.id, ri+1)
			access := []row{}
			for _, host := range hostIDs {
				access = append(access, row{"repository_id": id, "host_id": host, "identity": "fictional-" + id, "readable": true, "writable": true, "qemu_writable": true, "locking": true, "observed_at": stamp(0)})
			}
			repo := row{
				"id": id, "cluster_id": cluster.id,
				"name": []string{"Nightly vault", "Offsite archive", "Google Drive"}[ri], "kind": kind,
				"created_at": stamp(720), "updated_at": stamp(0),
				"access": row{
					"status": "ok", "readable": true, "writable": true,
					"total_bytes": 8 * 1024 * GiB, "available_bytes": 5 * 1024 * GiB,
					"observed_at": stamp(0),
				},
				"health":        row{"status": "online", "observed_at": stamp(0)},
				"member_access": access,
			}
			switch kind {
			case "s3":
				repo["s3_source"] = row{"endpoint": "https://objects.example.test", "bucket": "fictional-backups", "prefix": cluster.id, "region": "example-1"}
			case "gdrive":
				repo["gdrive_source"] = row{"account_id": "00000000000000000001", "account_email": "backups@example.com", "folder_id": "fictional-folder-" + cluster.id, "folder_name": "Nex Backups"}
			default:
				repo["source"] = row{"server": "backup.example.test", "export": "/vault/" + cluster.id}
			}
			f.backups[cluster.id] = append(f.backups[cluster.id], repo)
		}
		policyID := cluster.id + "-nightly"
		lastDispatch := now.Truncate(24 * time.Hour).Add(2*time.Hour + 30*time.Minute)
		if lastDispatch.After(now) {
			lastDispatch = lastDispatch.Add(-24 * time.Hour)
		}
		f.policies[cluster.id] = []row{{"id": policyID, "schedule_id": policyID + "-schedule", "cluster_id": cluster.id, "name": "Nightly workloads · simulated", "enabled": true, "paused": false, "repository_id": cluster.id + "-backup-1", "capture_mode": "stopped", "time_zone": "UTC", "rule": row{"frequency": "daily", "hour": 2, "minute": 30}, "vm_ids": vmIDs, "retention": row{"keep_latest": 7, "protect_newer_than": int64(24 * time.Hour)}, "limits": row{"max_concurrent": 2}, "revision": 2, "next_dispatch_at": lastDispatch.Add(24 * time.Hour).Format(time.RFC3339)}}
		archiveID := cluster.id + "-weekly"
		archiveVMs := vmIDs[len(vmIDs)-1:]
		archiveDispatch := lastDispatch.AddDate(0, 0, -int(lastDispatch.Weekday()))
		f.policies[cluster.id] = append(f.policies[cluster.id], row{"id": archiveID, "schedule_id": archiveID + "-schedule", "cluster_id": cluster.id, "name": "Weekly archive · simulated", "enabled": true, "paused": true, "repository_id": cluster.id + "-backup-2", "capture_mode": "stopped", "time_zone": "UTC", "rule": row{"frequency": "weekly", "hour": 2, "minute": 30, "weekdays": []int{0}}, "vm_ids": archiveVMs, "retention": row{"keep_latest": 4}, "revision": 1})
		f.points[cluster.id] = []row{}
		f.runs[cluster.id] = []row{}
		for day := range 7 {
			for vi, vmID := range vmIDs {
				vm := find(f.lists["vms"], vmID)
				id := fmt.Sprintf("%s-point-%d", vmID, day)
				// A policy's VMs start a few minutes apart, so the activity timeline stacks them.
				captured := lastDispatch.Add(-time.Duration(day)*24*time.Hour + time.Duration(vi)*2*time.Minute).Format(time.RFC3339)
				// Fictional backup sizes vary by VM and grow a little each day; the weekly archive point
				// below records none, as a point catalogued before Core recorded sizes would.
				size := int64(4+vi*3)*int64(GiB) + int64(day)*96*1024*1024
				point := row{"id": id, "repository_id": cluster.id + "-backup-1", "cluster_id": cluster.id, "source_vm_id": vmID, "source_vm_name": vm["name"], "captured_at": captured, "consistency": "stopped", "manifest_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte("fictional:"+id))), "protected": day == 6, "size_bytes": size, "own": true}
				f.points[cluster.id] = append(f.points[cluster.id], point)
				run := row{"operation_id": "demo-backup-" + id, "kind": "backup-scheduled", "recovery_point_id": id, "policy_id": policyID, "vm_id": vmID, "repository_id": cluster.id + "-backup-1", "host_id": vm["host_id"], "status": "succeeded", "updated_at": captured}
				f.runs[cluster.id] = append(f.runs[cluster.id], run)
			}
		}
		archiveVM := find(f.lists["vms"], archiveVMs[0])
		archivePoint := archiveVMs[0] + "-weekly-point"
		archiveTime := archiveDispatch.Format(time.RFC3339)
		f.points[cluster.id] = append(f.points[cluster.id], row{"id": archivePoint, "repository_id": cluster.id + "-backup-2", "cluster_id": cluster.id, "source_vm_id": archiveVMs[0], "source_vm_name": archiveVM["name"], "captured_at": archiveTime, "consistency": "stopped", "manifest_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte("fictional:"+archivePoint))), "protected": true, "own": true})
		f.runs[cluster.id] = append(f.runs[cluster.id], row{"operation_id": "demo-archive-" + archivePoint, "kind": "backup-scheduled", "policy_id": archiveID, "vm_id": archiveVMs[0], "repository_id": cluster.id + "-backup-2", "recovery_point_id": archivePoint, "host_id": archiveVM["host_id"], "status": "succeeded", "updated_at": archiveTime})
		// A test restore of the first VM's newest point shows it as restore tested.
		testedPoint := vmIDs[0] + "-point-0"
		testedAt := lastDispatch.Add(time.Hour).Format(time.RFC3339)
		f.runs[cluster.id] = append(f.runs[cluster.id], row{"operation_id": "demo-test-restore-" + testedPoint, "kind": "backup-restore-as-new", "vm_id": vmIDs[0], "source_vm_id": vmIDs[0], "repository_id": cluster.id + "-backup-1", "recovery_point_id": testedPoint, "host_id": find(f.lists["vms"], vmIDs[0])["host_id"], "status": "succeeded", "updated_at": testedAt})
		// A failed subsequent run keeps its last valid recovery point visible.
		f.runs[cluster.id] = append([]row{{"operation_id": "demo-failed-" + cluster.id, "kind": "backup-policy-run-now", "policy_id": policyID, "vm_id": vmIDs[0], "repository_id": cluster.id + "-backup-1", "host_id": master, "status": "failed", "error": "Simulated source VM is still running; previous stopped recovery point retained.", "updated_at": now.Format(time.RFC3339)}}, f.runs[cluster.id]...)
	}
	for i, vm := range f.lists["vms"] {
		f.lists["operations"] = append(f.lists["operations"], row{"id": "demo-create-" + vm["id"].(string), "host_id": vm["host_id"], "kind": "vm-create", "request_id": fmt.Sprintf("demo-request-%d", i), "status": "succeeded", "created_at": stamp(240 - i), "updated_at": stamp(240 - i), "actor": "fictional-operator"})
		f.lists["audit"] = append(f.lists["audit"], row{"id": i + 1, "actor": "fictional-operator", "action": "vm-create", "resource_id": vm["id"], "created_at": stamp(240 - i), "detail": "Simulated demo history; no operation was executed."})
	}
	for _, cluster := range clusters {
		run := f.runs[cluster.id][0]
		f.lists["operations"] = append([]row{{"id": run["operation_id"], "host_id": run["host_id"], "kind": "vm-backup", "request_id": run["operation_id"], "status": "failed", "error": run["error"], "created_at": run["updated_at"], "updated_at": run["updated_at"], "actor": "fictional-scheduler"}}, f.lists["operations"]...)
	}
	f.apps = newDemoApps(now, f)
	return f
}

func find(items []row, id string) row {
	for _, item := range items {
		if item["id"] == id {
			return item
		}
	}
	return nil
}
