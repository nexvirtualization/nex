// SPDX-License-Identifier: AGPL-3.0-only
package demo

import (
	"slices"
	"time"
)

// haReport is one cluster's fictional answer to GET /clusters/{id}/ha: three policies, the
// effective policy and checks of each VM, two held actions and a short history.
func haReport(clusterID string, vms []row, hosts []string, now time.Time) row {
	at := func(minutes int) string { return now.Add(-time.Duration(minutes) * time.Minute).Format(time.RFC3339) }
	hostDown := row{"id": "host-down", "kind": "host-down", "action": row{"kind": "restart-elsewhere"}}
	web := row{"id": "website", "kind": "http", "target": "https://web.example.test/health", "expect_status": 200, "max_response_ms": 2000, "interval_seconds": 30, "timeout_seconds": 5, "failures": 3, "action": row{"kind": "restart", "ask": true}}
	port := row{"id": "database-port", "kind": "tcp", "target": "db.example.test:5432", "interval_seconds": 30, "timeout_seconds": 5, "failures": 3, "action": row{"kind": "notify"}}
	stopped := row{"id": "vm-stopped", "kind": "vm-stopped", "interval_seconds": 30, "timeout_seconds": 5, "failures": 2, "action": row{"kind": "restart"}}
	// The API VMs are named directly in the web policy; the web tag covers the rest of the web tier.
	direct := []string{}
	for _, vm := range vms {
		if slices.Contains(vm["spec"].(row)["tags"].([]string), "api") {
			direct = append(direct, vm["id"].(string))
		}
	}
	slices.Sort(direct)
	policies := []row{
		{"id": "web-health", "name": "Web health", "vm_ids": direct, "tags": []string{"web"}, "triggers": []row{hostDown, web}, "return": row{"mode": "ask", "after_minutes": 15}, "placement": row{}, "limits": row{"priority": 70, "max_actions_per_hour": 3, "cooldown_minutes": 10}},
		{"id": "databases", "name": "Databases", "tags": []string{"database"}, "triggers": []row{hostDown, port, stopped}, "return": row{"mode": "stay"}, "placement": row{"preferred_host_ids": hosts[:1]},
			"limits": row{"priority": 90, "max_actions_per_hour": 2, "cooldown_minutes": 15, "quiet_hours": row{"start": "02:00", "end": "04:00", "time_zone": "Australia/Sydney"}}, "exclude_from_balancing": true},
		{"id": "host-failure", "name": "Host failure", "triggers": []row{hostDown}, "return": row{"mode": "move-back", "after_minutes": 10}, "placement": row{}, "limits": row{"priority": 50, "max_actions_per_hour": 3, "cooldown_minutes": 10}},
	}
	status, refusals, https := []row{}, row{}, 0
	for _, vm := range vms {
		id, tags := vm["id"].(string), vm["spec"].(row)["tags"].([]string)
		if _, bound := vm["spec"].(row)["devices"]; bound {
			refusals[id] = "Uses physical devices of its host, so it cannot run on another host."
		}
		policy, source := policies[2], "default"
		if slices.Contains(direct, id) {
			policy, source = policies[0], "direct"
		} else if i := slices.IndexFunc(policies[:2], func(p row) bool {
			return slices.ContainsFunc(tags, func(t string) bool { return slices.Contains(p["tags"].([]string), t) })
		}); i >= 0 {
			policy, source = policies[i], "tag"
		}
		checks := []row{}
		for _, t := range policy["triggers"].([]row) {
			check := row{"trigger_id": t["id"], "state": "ok", "since": at(600)}
			if t["kind"] == "http" {
				https++
				switch https {
				case 1:
					check["state"], check["failures"], check["detail"], check["since"] = "failing", 1, "HTTP 503, expected 200", at(1)
				case 2:
					check["state"], check["detail"] = "unknown", "The host running this check is not answering"
				case 3:
					check["state"], check["failures"], check["detail"], check["since"] = "fired", 3, "No answer within 2000 ms three times in a row", at(7)
				}
			}
			checks = append(checks, check)
		}
		status = append(status, row{"vm_id": id, "policy_id": policy["id"], "source": source, "checks": checks})
	}
	first := func(i int) string { return vms[i%len(vms)]["id"].(string) }
	return row{
		"cluster_id": clusterID, "authoritative": true, "connection": "fresh", "refusals": refusals, "status": status,
		"ha": row{"enabled": true, "policies": policies, "default_policy_id": "host-failure", "balancing": row{"mode": "suggest", "metric": "cpu", "threshold_percent": 80, "sustain_minutes": 10}},
		"approvals": []row{
			{"id": "approval-1", "policy_id": "web-health", "trigger_id": "website", "vm_id": first(0), "action": "restart", "reason": "No answer within 2000 ms three times in a row", "created_at": at(7)},
			{"id": "approval-2", "vm_id": first(1), "action": "move", "target_host_id": hosts[len(hosts)-1], "reason": "CPU stayed over 80% on its host for 10 minutes", "created_at": at(22)},
		},
		"events": []row{
			{"at": at(7), "vm_id": first(0), "policy_id": "web-health", "trigger_id": "website", "action": "restart", "result": "held", "detail": "Waiting for approval"},
			{"at": at(22), "vm_id": first(1), "action": "move", "result": "held", "detail": "Balancing suggestion waiting for approval"},
			{"at": at(95), "vm_id": first(2), "policy_id": "databases", "trigger_id": "database-port", "action": "notify", "result": "notified", "detail": "db.example.test:5432 refused the connection"},
			{"at": at(310), "vm_id": first(3), "policy_id": "host-failure", "trigger_id": "host-down", "action": "restart-elsewhere", "result": "done", "host_id": hosts[len(hosts)-1], "detail": "Started on the other host after its disk leases expired"},
			{"at": at(312), "vm_id": first(4), "policy_id": "host-failure", "trigger_id": "host-down", "action": "restart-elsewhere", "result": "refused", "detail": "Uses physical devices of its host, so it cannot run on another host."},
			{"at": at(1500), "vm_id": first(5), "policy_id": "web-health", "trigger_id": "website", "action": "restart", "result": "dismissed", "detail": "Dismissed by an operator"},
		},
	}
}
