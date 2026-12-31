// SPDX-License-Identifier: AGPL-3.0-only
package demo

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestPCIDeviceOwnershipMatchesHardware(t *testing.T) {
	fixtures := newFixtures(time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC))
	server := &Server{fixtures: fixtures}
	owners := map[string]map[string]string{}
	for _, vm := range fixtures.lists["vms"] {
		host := vm["host_id"].(string)
		if owners[host] == nil {
			owners[host] = map[string]string{}
		}
		devices, _ := vm["spec"].(row)["devices"].([]row)
		for _, device := range devices {
			address := device["address"].(string)
			if previous := owners[host][address]; previous != "" {
				t.Fatalf("host %s device %s assigned to both %s and %s", host, address, previous, vm["id"])
			}
			owners[host][address] = vm["id"].(string)
		}
	}
	assigned := 0
	for _, host := range fixtures.lists["hosts"] {
		for _, device := range server.demoPCI(host) {
			owner, _ := device["assigned_vm_id"].(string)
			if expected := owners[host["id"].(string)][device["address"].(string)]; owner != expected {
				t.Errorf("host %s device %s reports owner %s, want %s", host["id"], device["address"], owner, expected)
			}
			if owner != "" {
				assigned++
			}
		}
	}
	if assigned == 0 {
		t.Fatal("demo must retain assigned physical devices")
	}
}

// Fixture drift must not present registrations the real Core would reject.
func TestBackupDestinationsSatisfyCoreContract(t *testing.T) {
	fixtures := newFixtures(time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC))
	for _, destinations := range fixtures.backups {
		for _, destination := range destinations {
			data, err := json.Marshal(destination)
			if err != nil {
				t.Fatal(err)
			}
			var repository protocol.BackupRepository
			if err := json.Unmarshal(data, &repository); err != nil {
				t.Fatal(err)
			}
			if err := repository.Valid(); err != nil {
				t.Errorf("%s cannot be reported by Core: %v", repository.ID, err)
			}
		}
	}
}

func TestVMInventoryMatchesClusterPlacement(t *testing.T) {
	f := newFixtures(time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC))
	identities, names := map[string]bool{}, map[string]bool{}
	hostVMs := map[string]map[string]string{}
	hostNames := map[string]map[string]bool{}
	hostRunning := map[string]int{}
	for _, host := range f.lists["hosts"] {
		id := host["id"].(string)
		hostVMs[id] = map[string]string{}
		hostNames[id] = map[string]bool{}
	}
	for _, vm := range f.lists["vms"] {
		id, name := vm["id"].(string), vm["name"].(string)
		if id == "" || name == "" || identities[id] || names[name] {
			t.Fatalf("VM identity or name is empty or duplicated: %q / %q", id, name)
		}
		identities[id], names[name] = true, true
		hostID := vm["host_id"].(string)
		host := find(f.lists["hosts"], hostID)
		if host == nil || host["cluster_id"] != vm["cluster_id"] {
			t.Fatalf("%s assigned outside its cluster: %s", id, hostID)
		}
		hostVMs[hostID][id] = vm["state"].(string)
		hostNames[hostID][name] = true
		if vm["state"] == "running" {
			hostRunning[hostID]++
		}
		usage := vm["usage"].(row)
		if cpu, ok := usage["cpu_percent"].(int); ok && (cpu < 0 || cpu > 100) {
			t.Errorf("%s reports impossible CPU utilization: %d", id, cpu)
		}
		if usage["disk_used_bytes"].(uint64) > usage["disk_capacity_bytes"].(uint64) {
			t.Errorf("%s uses more disk than its capacity", id)
		}
		spec := vm["spec"].(row)
		tags := map[string]bool{}
		for _, tag := range spec["tags"].([]string) {
			if tag == "" || tags[tag] {
				t.Errorf("%s has empty or duplicate tag %q", id, tag)
			}
			tags[tag] = true
		}
		for _, disk := range spec["disks"].([]row) {
			storage := find(f.lists["storage"], disk["storage_id"].(string))
			if storage == nil || storage["cluster_id"] != vm["cluster_id"] {
				t.Fatalf("%s has storage outside its cluster", id)
			}
			accessible := false
			for _, access := range storage["member_access"].([]row) {
				if access["host_id"] == hostID && access["qemu_writable"] == true {
					accessible = true
				}
			}
			if !accessible {
				t.Errorf("%s host cannot write its disk", id)
			}
		}
		for _, nic := range spec["nics"].([]row) {
			network := find(f.lists["networks"], nic["network_id"].(string))
			if network == nil || network["cluster_id"] != vm["cluster_id"] {
				t.Fatalf("%s has a network outside its cluster", id)
			}
			accessible := false
			for _, access := range network["member_access"].([]row) {
				if access["host_id"] == hostID && access["uplink_present"] == true {
					accessible = true
				}
			}
			if !accessible {
				t.Errorf("%s host cannot access its network", id)
			}
		}
	}
	for _, host := range f.lists["hosts"] {
		id := host["id"].(string)
		inventory := host["inventory"].(row)["vms"].([]row)
		actual := map[string]string{}
		for _, vm := range inventory {
			actual[vm["id"].(string)] = vm["state"].(string)
		}
		if len(inventory) != len(actual) || !reflect.DeepEqual(actual, hostVMs[id]) {
			t.Errorf("%s inventory does not match VM placements: got %v, want %v", id, actual, hostVMs[id])
		}
		report := f.members[host["cluster_id"].(string)]
		var member row
		for _, candidate := range report["members"].([]row) {
			if candidate["host_id"] == id {
				if member != nil {
					t.Fatalf("%s appears twice in its cluster membership", id)
				}
				member = candidate
			}
		}
		if member == nil {
			t.Fatalf("%s is absent from its cluster membership", id)
		}
		guests := member["guests"].(row)
		actualNames := map[string]bool{}
		for _, name := range guests["names"].([]string) {
			actualNames[name] = true
		}
		if guests["known"] != true || guests["total"] != len(hostVMs[id]) || guests["running"] != hostRunning[id] ||
			len(guests["names"].([]string)) != len(actualNames) || !reflect.DeepEqual(actualNames, hostNames[id]) {
			t.Errorf("%s membership guest inventory does not match its VM assignments: %v", id, guests)
		}
	}
}

func TestBackupReferencesStayWithinSourceCluster(t *testing.T) {
	f := newFixtures(time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC))
	for clusterID, policies := range f.policies {
		for _, policy := range policies {
			repository := find(f.backups[clusterID], policy["repository_id"].(string))
			if policy["cluster_id"] != clusterID || repository == nil || repository["cluster_id"] != clusterID {
				t.Fatalf("%s policy has a repository outside its cluster", policy["id"])
			}
			for _, vmID := range policy["vm_ids"].([]string) {
				vm := find(f.lists["vms"], vmID)
				if vm == nil || vm["cluster_id"] != clusterID {
					t.Errorf("%s policy references VM %s outside its cluster", policy["id"], vmID)
				}
			}
		}
		// An application's point and run name an application the cluster reports, or one it kept.
		app := func(id any) bool {
			view := f.apps.views[clusterID]
			return slices.ContainsFunc(view.Applications, func(a protocol.AppStatus) bool { return a.Application.ID == id }) ||
				slices.ContainsFunc(view.Kept, func(k protocol.AppKept) bool { return k.Application.ID == id })
		}
		for _, point := range f.points[clusterID] {
			repository := find(f.backups[clusterID], point["repository_id"].(string))
			if point["source_kind"] == protocol.BackupSourceApp {
				if point["cluster_id"] != clusterID || !app(point["source_app_id"]) || repository == nil || repository["cluster_id"] != clusterID {
					t.Fatalf("%s recovery point has an unresolved or cross-cluster application", point["id"])
				}
				continue
			}
			vm := find(f.lists["vms"], point["source_vm_id"].(string))
			if point["cluster_id"] != clusterID || vm == nil || vm["cluster_id"] != clusterID || repository == nil || repository["cluster_id"] != clusterID {
				t.Fatalf("%s recovery point has an unresolved or cross-cluster source", point["id"])
			}
			if point["source_vm_name"] != vm["name"] {
				t.Errorf("%s recovery point names the wrong source VM", point["id"])
			}
		}
		for _, run := range f.runs[clusterID] {
			repository := find(f.backups[clusterID], run["repository_id"].(string))
			if appID, ok := run["app_id"]; ok {
				point, hasPoint := run["recovery_point_id"].(string)
				if !app(appID) || repository == nil || repository["cluster_id"] != clusterID || hasPoint && find(f.points[clusterID], point)["source_app_id"] != appID {
					t.Fatalf("%s run has an unresolved application, repository or point", run["operation_id"])
				}
				continue
			}
			vm := find(f.lists["vms"], run["vm_id"].(string))
			if vm == nil || vm["cluster_id"] != clusterID || repository == nil || repository["cluster_id"] != clusterID || run["host_id"] != vm["host_id"] {
				t.Fatalf("%s run has an unresolved or misplaced VM/repository/host", run["operation_id"])
			}
			if policyID, ok := run["policy_id"].(string); ok && find(policies, policyID) == nil {
				t.Errorf("%s run references an unknown policy", run["operation_id"])
			}
			if pointID, ok := run["recovery_point_id"].(string); ok {
				point := find(f.points[clusterID], pointID)
				if point == nil || point["source_vm_id"] != vm["id"] || point["repository_id"] != run["repository_id"] {
					t.Errorf("%s run references the wrong recovery point", run["operation_id"])
				}
			}
		}
	}
}

// The demo shows every disk cache state: disks saved before cache settings and stored modes.
func TestDemoShowsEveryDiskCacheState(t *testing.T) {
	f := newFixtures(time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC))
	states := map[string]bool{}
	for _, vm := range f.lists["vms"] {
		cache, _ := vm["spec"].(row)["disks"].([]row)[0]["cache"].(string)
		states[cache] = true
	}
	for _, want := range []string{"", "none", "writeback"} {
		if !states[want] {
			t.Errorf("no demo disk with cache %q", want)
		}
	}
}
