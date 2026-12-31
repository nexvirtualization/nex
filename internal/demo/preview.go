// SPDX-License-Identifier: AGPL-3.0-only
package demo

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func previewHandler(path string) func(*fixtures, http.ResponseWriter, *http.Request) {
	tail, ok := strings.CutPrefix(path, "/api/v1/")
	if !ok {
		return nil
	}
	p := strings.Split(tail, "/")
	switch {
	case len(p) == 4 && p[0] == "clusters" && p[2] == "backup-restore" && p[3] == "preview":
		return func(f *fixtures, w http.ResponseWriter, r *http.Request) { f.restorePreview(w, r, p[1]) }
	case len(p) == 3 && p[0] == "vms" && p[2] == "migrate-preflight":
		return func(f *fixtures, w http.ResponseWriter, r *http.Request) { f.migratePreflight(w, r, p[1]) }
	case len(p) == 3 && p[0] == "vms" && p[2] == "migrate-preview":
		return func(f *fixtures, w http.ResponseWriter, r *http.Request) { f.migratePreview(w, r, p[1]) }
	case len(p) == 6 && p[0] == "clusters" && p[2] == "members" && p[4] == "evacuation" && p[5] == "preview":
		return func(f *fixtures, w http.ResponseWriter, r *http.Request) { f.evacuationPreview(w, r, p[1], p[3]) }
	case len(p) == 2 && p[0] == "storage" && p[1] == "discover":
		return func(f *fixtures, w http.ResponseWriter, r *http.Request) { f.storageDiscover(w, r) }
	case len(p) == 4 && p[0] == "clusters" && p[2] == "recovery" && p[3] == "discover":
		return func(f *fixtures, w http.ResponseWriter, r *http.Request) { f.recoveryDiscover(w, r, p[1]) }
	}
	return nil
}

func demoMove(vm row, target string) protocol.ClusterVMMovePreview {
	plan := protocol.ClusterVMMovePreview{VMID: vm["id"].(string), TargetHostID: target, Live: vm["state"] == "running"}
	switch {
	case vm["host_id"] == target:
		plan.Blocker = "The VM is already on this host."
	case vm["spec"].(row)["devices"] != nil:
		plan.Blocker = "The VM has host PCI devices attached."
	case vm["state"] == "paused":
		plan.Blocker = "The VM is paused."
	}
	return plan
}

func validPreviewID(id string) bool {
	return strings.TrimSpace(id) != "" && len(id) <= 200 && !strings.ContainsAny(id, "\r\n\x00")
}

func (f *fixtures) migratePreflight(w http.ResponseWriter, r *http.Request, id string) {
	var body *struct{}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&body) != nil || body == nil || d.Decode(new(any)) != io.EOF {
		fail(w, 400, "Preflight expects an empty object.")
		return
	}
	vm := find(f.lists["vms"], id)
	if vm == nil {
		fail(w, 404, "VM not found.")
		return
	}
	out := protocol.ClusterVMMovePreview{VMID: id}
	for _, host := range f.lists["hosts"] {
		if host["cluster_id"] != vm["cluster_id"] {
			continue
		}
		target := host["id"].(string)
		if host["connection"] != "fresh" {
			out.Targets = append(out.Targets, protocol.ClusterVMMovePreview{VMID: id, TargetHostID: target, Unchecked: true, Blocker: "No fresh target response."})
			continue
		}
		out.Targets = append(out.Targets, demoMove(vm, target))
	}
	reply(w, 200, out)
}

func (f *fixtures) migratePreview(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		Target string `json:"target_host_id"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&body) != nil || d.Decode(new(any)) != io.EOF || !validPreviewID(id) || !validPreviewID(body.Target) {
		fail(w, 400, "A VM and target_host_id are required.")
		return
	}
	vm := find(f.lists["vms"], id)
	host := find(f.lists["hosts"], body.Target)
	if vm == nil || host == nil {
		fail(w, 404, "VM or target host not found.")
		return
	}
	if vm["cluster_id"] != host["cluster_id"] {
		fail(w, 409, "The target host is outside the VM's cluster.")
		return
	}
	reply(w, 200, demoMove(vm, body.Target))
}

func (f *fixtures) evacuationPreview(w http.ResponseWriter, r *http.Request, cluster, id string) {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	var body map[string]any
	if err := d.Decode(&body); err != io.EOF && (err != nil || body == nil || len(body) != 0 || d.Decode(new(any)) != io.EOF) {
		fail(w, 400, "Evacuation preview takes no parameters.")
		return
	}
	if !validPreviewID(cluster) || !validPreviewID(id) {
		fail(w, 400, "Cluster and host are required.")
		return
	}
	host := find(f.lists["hosts"], id)
	if host == nil || find(f.lists["clusters"], cluster) == nil {
		fail(w, 404, "Cluster or host not found.")
		return
	}
	if host["cluster_id"] != cluster {
		fail(w, 409, "This host is outside the selected cluster.")
		return
	}
	plan := protocol.ClusterEvacuationPreview{HostID: id, VMs: []protocol.ClusterEvacuationVM{}}
	for _, vm := range f.lists["vms"] {
		if vm["host_id"] != id {
			continue
		}
		item := protocol.ClusterEvacuationVM{VMID: vm["id"].(string), Name: vm["name"].(string), WasRunning: vm["state"] == "running", State: protocol.ClusterEvacuationVMBlocked, Reason: "No other host in this cluster."}
		for _, target := range f.lists["hosts"] {
			if target["cluster_id"] != cluster || target["id"] == id {
				continue
			}
			move := demoMove(vm, target["id"].(string))
			item.Reason = move.Blocker
			if item.Reason == "" {
				item.State = protocol.ClusterEvacuationVMPending
				item.TargetHostID = move.TargetHostID
			}
			break
		}
		plan.VMs = append(plan.VMs, item)
	}
	reply(w, 200, plan)
}

func (f *fixtures) restorePreview(w http.ResponseWriter, r *http.Request, cluster string) {
	var req protocol.RestorePreviewRequest
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF || !validPreviewID(req.RequestID) || !req.NetworkMap.Valid() {
		fail(w, 400, "Check the restore choices.")
		return
	}
	point := find(f.points[cluster], req.RecoveryPointID)
	host := find(f.lists["hosts"], req.HostID)
	if point == nil || point["repository_id"] != req.RepositoryID || host == nil || host["cluster_id"] != cluster {
		fail(w, 404, "Host or backup not found.")
		return
	}
	name := point["source_vm_name"].(string)
	out := protocol.RestorePreview{VMID: "00000000-0000-4000-8000-000000000001", Mode: "copy", Name: req.NewVMName, SourceClusterID: cluster, SuggestedStorageID: cluster + "-nfs"}
	if req.OriginalVMID != "" {
		if req.OriginalVMID != point["source_vm_id"] {
			fail(w, 409, "Choose a backup of this VM.")
			return
		}
		out.Mode, out.VMID, out.Name, out.OriginalID, out.OriginalName = "replace", req.OriginalVMID, name, true, true
	} else {
		if out.Name == "" || out.Name == name {
			out.Name = name + "-restored"
		}
		out.Advisories = append(out.Advisories, protocol.BackupAdvisory{Code: "id_taken", Subject: "VM ID", Message: "The original VM still exists. The copy gets a new ID."})
	}
	network := protocol.RecoveryNetworkChoice{ID: "dmz", Name: "DMZ (VLAN 30)"}
	choice := req.NetworkMap[network.ID]
	match, target := "unmatched", ""
	for _, n := range f.lists["networks"] {
		if n["cluster_id"] != cluster {
			continue
		}
		network.Choices = append(network.Choices, protocol.RecoveryChoice{ID: n["id"].(string), Name: n["name"].(string)})
		if n["id"] == choice.NetworkID {
			match, target, network.MappedTo = "mapped", n["name"].(string), choice.NetworkID
		}
	}
	if choice.Skip {
		match = "skipped"
	}
	message := "Choose a network for both adapters or add them later."
	if match == "mapped" {
		message = "Both adapters will connect to " + target + "."
	} else if choice.Skip {
		message = "Both adapters will be left out."
	}
	out.Advisories = append(out.Advisories, protocol.BackupAdvisory{Code: "network_" + match, Subject: network.Name, Message: message})
	for _, mac := range []string{"52:54:00:12:34:56", "52:54:00:12:34:57"} {
		out.Adapters = append(out.Adapters, protocol.RestoreAdapter{Network: network, Match: match, TargetName: target, Recorded: protocol.VMNIC{NetworkID: network.ID, MAC: mac, Model: "virtio", MTU: 1500}})
	}
	reply(w, 200, out)
}
