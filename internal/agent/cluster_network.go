// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterNetworkPath = "/api/v1/cluster/networks/"

// clusterNetworkAccessAwaiting is a host's access error until it has reported.
const clusterNetworkAccessAwaiting = "awaiting member reconciliation"

var clusterNetworkMu sync.Mutex
var clusterReadyMembership = Membership                                                     // test seam for callers that must not take a second membership snapshot
var clusterNetworkAccess = map[string]map[string]map[string]protocol.ClusterNetworkAccess{} // dir -> network -> host -> access
var privateNetworkReconciled = map[string]map[string]map[string]protocol.ClusterNetworkAccess{}

// applyClusterNetwork materializes one master-owned VLAN on this member. Tests stub it.
var applyClusterNetwork = applyClusterNetworkNative

func clusterNetworkAccessFor(s *Store) map[string]map[string]protocol.ClusterNetworkAccess {
	if clusterNetworkAccess[s.dir] == nil {
		clusterNetworkAccess[s.dir] = map[string]map[string]protocol.ClusterNetworkAccess{}
	}
	return clusterNetworkAccess[s.dir]
}

// readyClusterMembers lists the other ready hosts this cluster master is responsible for, or nil
// when this host is not the master. Only the master reports member access: a member has no
// members of its own, and rows for a host no longer in the cluster must stop being reported.
func readyClusterMembers(s *Store) []string {
	membership, err := clusterReadyMembership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return nil
	}
	peers := clusterConfirmationPeers(membership, s.State.HostID)
	out := make([]string, len(peers))
	for i, member := range peers {
		out[i] = member.HostID
	}
	return out
}

// ClusterNetworkMemberAccess overlays process-local member observations onto the master's
// durable VLAN registrations. Access is never rehydrated from disk after restart.
func ClusterNetworkMemberAccess(s *Store, networks []protocol.NetworkRegistration) []protocol.NetworkRegistration {
	membership, err := clusterReadyMembership(s)
	if err != nil {
		membership = protocol.ClusterMembership{}
	}
	return clusterNetworkMemberAccess(s, membership, networks)
}

// clusterNetworkMemberAccess is ClusterNetworkMemberAccess for a caller that already holds the
// membership, and maybe its lock.
func clusterNetworkMemberAccess(s *Store, membership protocol.ClusterMembership, networks []protocol.NetworkRegistration) []protocol.NetworkRegistration {
	clusterNetworkMu.Lock()
	defer clusterNetworkMu.Unlock()
	accesses := clusterNetworkAccessFor(s)
	isMaster := membership.MasterHostID == s.State.HostID
	var members []string
	if isMaster {
		for _, member := range clusterConfirmationPeers(membership, s.State.HostID) {
			members = append(members, member.HostID)
		}
	}
	out := append([]protocol.NetworkRegistration(nil), networks...)
	for i := range out {
		out[i].MemberAccess = nil
		if !protocol.IsClusterSharedNetwork(out[i]) {
			continue
		}
		generation := protocol.NetworkGeneration(out[i])
		hosts := members
		if out[i].Kind == "private" && isMaster {
			hosts = append([]string{s.State.HostID}, members...)
			hosts = slices.DeleteFunc(hosts, func(host string) bool {
				return out[i].Private == nil || !slices.ContainsFunc(out[i].Private.Bindings, func(binding protocol.PrivateBinding) bool { return binding.HostID == host })
			})
		}
		if out[i].Kind == "shared" && isMaster {
			hosts = append([]string{s.State.HostID}, members...)
			hosts = slices.DeleteFunc(hosts, func(host string) bool { return protocol.LocalBridge(out[i], host) == "" })
		}
		digest := ""
		privateBlocked := false
		if out[i].Kind == "private" && isMaster && out[i].Private != nil {
			digest, _ = privateEndpointDigest(*out[i].Private, generation, membership.Generation)
			clusterStorageMu.Lock()
			storage, err := loadClusterStorage(s)
			privateBlocked = err != nil || storage.Mutations[clusterResourceMutationKey("network", out[i].ID)] != ""
			clusterStorageMu.Unlock()
		}
		for _, hostID := range hosts {
			if out[i].Kind == "shared" && hostID == s.State.HostID {
				// The master sends itself no report: it looks at its own bridge.
				access := protocol.ClusterNetworkAccess{NetworkID: out[i].ID, HostID: hostID, Generation: generation, ObservedAt: time.Now().UTC()}
				if err := masterSharedBridgeError(out[i], hosts, accesses[out[i].ID], hostID); err != nil {
					access.Error = err.Error()
				} else {
					access.Bridge, access.UplinkPresent = protocol.LocalBridge(out[i], hostID), true
				}
				out[i].MemberAccess = append(out[i].MemberAccess, access)
				continue
			}
			access := accesses[out[i].ID][hostID]
			current := access.HostID == hostID
			switch out[i].Kind {
			case "shared":
				current = current && currentSharedAccess(out[i], access)
			case "private":
				current = current && !privateBlocked && access.Generation == generation && access.MembershipGeneration == membership.Generation && access.EndpointDigest == digest && access.ExpiresAt != nil && time.Now().Before(*access.ExpiresAt)
			}
			if current {
				out[i].MemberAccess = append(out[i].MemberAccess, access)
				continue
			}
			access = protocol.ClusterNetworkAccess{
				NetworkID: out[i].ID, HostID: hostID, Generation: generation,
				Error: clusterNetworkAccessAwaiting,
			}
			if out[i].Kind == "private" {
				access.State, access.Error = "unknown", "awaiting private network path verification"
			}
			out[i].MemberAccess = append(out[i].MemberAccess, access)
		}
	}
	return out
}

// Members report their bridge on every reconciliation, even between probes. A stale report
// or one for a previous host list says nothing about the bridge in use now.
func currentSharedAccess(n protocol.NetworkRegistration, row protocol.ClusterNetworkAccess) bool {
	age := time.Since(row.ObservedAt)
	if row.NetworkID != n.ID || row.Generation != protocol.NetworkGeneration(n) || age < 0 || age > sharedBridgeFailedInterval {
		return false
	}
	if row.Error != "" {
		return row.Error != clusterNetworkAccessAwaiting
	}
	return row.UplinkPresent && row.Bridge != "" && row.Bridge == protocol.LocalBridge(n, row.HostID)
}

// masterSharedBridgeError is why the master's own bridge cannot be used. A port can have a link and
// still lead nowhere, so the bridge also fails while two or more of the hosts tested lately were not
// heard and none was. A single one is more likely cut off itself, and only its own row fails. With no
// other host in the network there is nobody to reach.
func masterSharedBridgeError(n protocol.NetworkRegistration, hosts []string, rows map[string]protocol.ClusterNetworkAccess, master string) error {
	bridge := protocol.LocalBridge(n, master)
	if err := vmhost.CheckSharedBridgeUp(bridge); err != nil || len(n.Bridges) == 1 {
		return err
	}
	if err := vmhost.CheckSharedBridgeLink(bridge); err != nil {
		return err
	}
	unheard := 0
	for _, host := range hosts {
		row := rows[host]
		if host == master || !currentSharedAccess(n, row) {
			continue
		}
		if row.Error == "" {
			return nil
		}
		if strings.HasSuffix(row.Error, sharedBridgeUnreachable) {
			unheard++
		}
	}
	if unheard > 1 {
		return errors.New(bridge + " can't reach any other host on this network. Check its cable and switch port.")
	}
	return nil
}

// sharedNetworkEdits counts the changes of each shared network's host list in progress. The master
// places no VM on one meanwhile. Process-local: a restart ends the edit too.
var sharedNetworkEdits = map[string]int{} // dir, network; under clusterNetworkMu

func holdSharedNetwork(s *Store, networkID string) (release func()) {
	key := s.dir + "\x00" + networkID
	clusterNetworkMu.Lock()
	sharedNetworkEdits[key]++
	clusterNetworkMu.Unlock()
	return func() {
		clusterNetworkMu.Lock()
		sharedNetworkEdits[key]--
		clusterNetworkMu.Unlock()
	}
}

func editingSharedNetwork(s *Store, id string) bool {
	clusterNetworkMu.Lock()
	defer clusterNetworkMu.Unlock()
	return sharedNetworkEdits[s.dir+"\x00"+id] > 0
}

// sharedNetworkRefusal is why host cannot take a VM on shared network n, which carries the master's
// access rows. A row of an older generation says nothing about the bridge the host uses now. A check
// that has not finished is no refusal of the host, so a move waits for it or tries again.
func sharedNetworkRefusal(membership protocol.ClusterMembership, n protocol.NetworkRegistration, host string) error {
	name := clusterVMCopyHostName(membership, host)
	if protocol.LocalBridge(n, host) == "" {
		return targetRefusal(errors.New(n.Name + " isn't set up on " + name))
	}
	i := slices.IndexFunc(n.MemberAccess, func(row protocol.ClusterNetworkAccess) bool { return row.HostID == host })
	if i < 0 || !currentSharedAccess(n, n.MemberAccess[i]) {
		return errors.New(n.Name + " on " + name + " is still being checked. Try again in a moment.")
	}
	if n.MemberAccess[i].Error != "" {
		return targetRefusal(errors.New("host " + name + " cannot use network " + n.Name + ": " + n.MemberAccess[i].Error))
	}
	return nil
}

// sharedNetworkAdmission refuses to place next on host while a shared network it uses does not work
// there. A network the VM already uses, in previous, is left alone. The caller holds clusterVMMu up to
// saving the VM's record, so a change of the network's hosts sees either that record or this refusal.
func sharedNetworkAdmission(s *Store, membership protocol.ClusterMembership, host string, previous, next protocol.VMCreateSpec) error {
	if len(next.NICs) == 0 {
		return nil
	}
	networks, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil {
		return errors.New("master network observation is unavailable")
	}
	networks = slices.DeleteFunc(networks, func(n protocol.NetworkRegistration) bool {
		return (!n.Tombstone && n.Kind != "shared") || !clusterVMUsesResource(next, "network", n.ID) || clusterVMUsesResource(previous, "network", n.ID)
	})
	// A resumed move tolerates a missing observation, but a confirmed
	// failure on any other adapter must still stop it.
	var pending error
	for _, n := range clusterNetworkMemberAccess(s, membership, networks) {
		if n.Tombstone {
			return targetRefusal(fmt.Errorf("network %s has been removed", n.ID))
		}
		if err := sharedNetworkRefusal(membership, n, host); errors.Is(err, errClusterVMMigrationTargetRefused) {
			return err
		} else if err != nil {
			pending = err
		} else if editingSharedNetwork(s, n.ID) {
			pending = errors.New(n.Name + " is being changed. Try again in a moment.")
		}
	}
	return pending
}

// A member may still report a shared network the master has edited or removed.
func currentSharedNetwork(master []protocol.NetworkRegistration, report protocol.NetworkRegistration) bool {
	return slices.ContainsFunc(master, func(n protocol.NetworkRegistration) bool {
		return n.ID == report.ID && n.Name == report.Name && n.Kind == "shared" && !n.Tombstone && n.ClusterID == report.ClusterID &&
			protocol.NetworkGeneration(n) == protocol.NetworkGeneration(report) && slices.Equal(n.Bridges, report.Bridges)
	})
}

// A deletion reserves the network under clusterVMMu before starting native work.
func networkChangePending(s *Store, id string) bool {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	return editingSharedNetwork(s, id) || clusterResourceMutationRefusal(s, protocol.VMCreateSpec{NICs: []protocol.VMNIC{{NetworkID: id}}}) != nil
}

func sharedBridgePlacement(s *Store, membership protocol.ClusterMembership, host string, n protocol.NetworkRegistration) error {
	if n.Kind != "shared" || networkChangePending(s, n.ID) {
		return errors.New("shared network is unavailable or being changed")
	}
	return sharedNetworkRefusal(membership, clusterNetworkMemberAccess(s, membership, []protocol.NetworkRegistration{n})[0], host)
}

// localSharedNetworkFailure is why this host's own bridge for shared network n failed its last test.
func localSharedNetworkFailure(s *Store, n protocol.NetworkRegistration) error {
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	if membership.MasterHostID == s.State.HostID {
		for _, row := range clusterNetworkMemberAccess(s, membership, []protocol.NetworkRegistration{n})[0].MemberAccess {
			if row.HostID == s.State.HostID && row.Error != "" {
				return errors.New(row.Error)
			}
		}
		return nil
	}
	if err := vmhost.CheckSharedBridgeUp(n.Source); err != nil {
		return err
	}
	if protocol.LocalBridge(n, membership.MasterHostID) != "" {
		if err := vmhost.CheckSharedBridgeLink(n.Source); err != nil {
			return err
		}
	}
	sharedBridgeTests.Lock()
	defer sharedBridgeTests.Unlock()
	if err := sharedBridgeTests.byKey[s.dir+"\x00"+n.ID].refusal; err != errSharedBridgeUntested {
		return err
	}
	return nil
}

// ClusterNetworkHandler serves master-owned VLAN desired state and member access reports.
func ClusterNetworkHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == clusterNetworkPath+"private-preflight" {
			privatePreflightHandler(s, w, r)
			return
		}
		if r.URL.Path == clusterNetworkPath+"private-probe" {
			privateNetworkProbeHandler(s, w, r)
			return
		}
		member, err := AuthenticateClusterPeer(s, r)
		if err != nil {
			http.Error(w, "peer rejected", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/private-access") {
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, clusterNetworkPath), "/private-access")
			if id == "" || strings.ContainsAny(id, "/\\") {
				http.Error(w, "invalid private network", http.StatusBadRequest)
				return
			}
			access, err := privateNetworkAccess(s, id, member.HostID)
			if err != nil {
				http.Error(w, "private network access unavailable", http.StatusConflict)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(access)
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/access") {
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, clusterNetworkPath), "/access")
			var access protocol.ClusterNetworkAccess
			if id == "" || json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&access) != nil || access.HostID != member.HostID || access.NetworkID != id {
				http.Error(w, "invalid access report", http.StatusBadRequest)
				return
			}
			networks, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
			if err != nil {
				http.Error(w, clusterJournalIncomplete, http.StatusServiceUnavailable)
				return
			}
			found, private, shared := false, false, false
			var privateNetwork protocol.NetworkRegistration
			for _, n := range networks {
				if n.ID == id && protocol.IsClusterSharedNetwork(n) && protocol.NetworkGeneration(n) == access.Generation &&
					(n.Kind != "shared" || protocol.LocalBridge(n, member.HostID) != "") {
					private, shared = n.Kind == "private", n.Kind == "shared"
					privateNetwork = n
					if n.Kind == "private" && (access.State == "ready" || access.UplinkPresent || access.PolicyVerified || len(access.Peers) != 0) {
						http.Error(w, "private readiness requires master-coordinated path probes", http.StatusBadRequest)
						return
					}
					found = true
					break
				}
			}
			if !found {
				http.Error(w, "network generation unavailable", http.StatusConflict)
				return
			}
			if private {
				membership, err := Membership(s)
				if err != nil || privateNetwork.Private == nil {
					http.Error(w, "private authority unavailable", http.StatusConflict)
					return
				}
				digest, err := privateEndpointDigest(*privateNetwork.Private, protocol.NetworkGeneration(privateNetwork), membership.Generation)
				if err != nil || access.MembershipGeneration != membership.Generation || access.EndpointDigest != digest {
					http.Error(w, "private authority changed", http.StatusConflict)
					return
				}
				clusterNetworkMu.Lock()
				if privateNetworkReconciled[s.dir] == nil {
					privateNetworkReconciled[s.dir] = map[string]map[string]protocol.ClusterNetworkAccess{}
				}
				if privateNetworkReconciled[s.dir][id] == nil {
					privateNetworkReconciled[s.dir][id] = map[string]protocol.ClusterNetworkAccess{}
				}
				if access.State == "unknown" && access.Error == "awaiting private network path verification" {
					access.ObservedAt = time.Now().UTC()
					privateNetworkReconciled[s.dir][id][member.HostID] = access
				} else {
					delete(privateNetworkReconciled[s.dir][id], member.HostID)
				}
				clusterNetworkMu.Unlock()
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if shared && !access.ObservedAt.IsZero() {
				// Rows are compared with the master's clock (masterSharedBridgeError).
				access.ObservedAt = time.Now().UTC()
			}
			clusterNetworkMu.Lock()
			accesses := clusterNetworkAccessFor(s)
			if accesses[id] == nil {
				accesses[id] = map[string]protocol.ClusterNetworkAccess{}
			}
			accesses[id][member.HostID] = access
			clusterNetworkMu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		q := r.URL.Query()
		clone := q.Get("for_clone")
		if q.Has("for_clone") && (clone != "admit" && clone != "define" || q.Has("restore_operation_id")) {
			http.Error(w, "invalid clone network request", http.StatusBadRequest)
			return
		}
		// Check the reservation before reading the journal. Once the master knows about
		// this restore, later edits cannot take its bridge away.
		if r.Method == http.MethodGet && q.Has("restore_operation_id") {
			id := strings.TrimPrefix(r.URL.Path, clusterNetworkPath)
			op := q.Get("restore_operation_id")
			if !protocol.ValidSnapshotOperationID(op) {
				http.Error(w, "invalid restore operation", http.StatusBadRequest)
				return
			}
			run, err := loadClusterBackupRun(s, op)
			if err != nil || run.ClusterID != s.State.ClusterID || run.HostID != member.HostID || !restoreUsesNetwork(run, id) || networkChangePending(s, id) {
				http.Error(w, "restore network unavailable", http.StatusConflict)
				return
			}
		}
		if clone == "define" {
			id := strings.TrimPrefix(r.URL.Path, clusterNetworkPath)
			clusterVMMu.Lock()
			state, err := loadClusterVMs(s)
			clusterVMMu.Unlock()
			inv := state.Inventory[member.HostID]
			if err != nil || inv.Generation != member.Generation || !slices.Contains(inv.CloneNetworks, id) {
				http.Error(w, "clone network claim unavailable", http.StatusConflict)
				return
			}
		}
		// A member removes what an authoritative list omits, so an incomplete journal must
		// never be served as a short list: it answers 503 and the member removes nothing.
		applied, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
		if err != nil {
			http.Error(w, clusterJournalIncomplete, http.StatusServiceUnavailable)
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/uplink-probe") {
			armUplinkProbe(w, r, s, member, applied, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, clusterNetworkPath), "/uplink-probe"))
			return
		}
		if id, probeID, found := strings.Cut(strings.TrimPrefix(r.URL.Path, clusterNetworkPath), "/uplink-probe/"); r.Method == http.MethodPost && found {
			finishUplinkProbe(w, r, s, member, id, probeID)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == strings.TrimSuffix(clusterNetworkPath, "/") {
			out := []protocol.NetworkRegistration{}
			for _, n := range applied {
				// The peer list is live-only, like the repository list: a member infers a
				// removal from absence in an authoritative list, never from a wire tombstone.
				if protocol.IsClusterSharedNetwork(n) && !n.Tombstone {
					out = append(out, clusterNetworkFor(n, member.HostID, s.State.HostID))
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, clusterNetworkPath) {
			http.NotFound(w, r)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, clusterNetworkPath)
		if id == "" || strings.ContainsAny(id, "/\\") {
			http.NotFound(w, r)
			return
		}
		for _, n := range applied {
			if n.ID == id && protocol.IsClusterSharedNetwork(n) && !n.Tombstone {
				if q.Has("for_clone") {
					m, err := Membership(s)
					if err != nil || sharedBridgePlacement(s, m, member.HostID, n) != nil {
						http.Error(w, "clone network unavailable", http.StatusConflict)
						return
					}
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(clusterNetworkFor(n, member.HostID, s.State.HostID))
				return
			}
		}
		http.NotFound(w, r)
	})
}

// clusterNetworkFor resolves the master's registration for one member: that host's own uplink
// and bridge, both empty while it has no uplink yet, and none of the other hosts' rows. A shared
// network keeps its whole host list, which a member needs when it becomes the master.
func clusterNetworkFor(n protocol.NetworkRegistration, host, master string) protocol.NetworkRegistration {
	n.MemberAccess, n.HostID = nil, host
	if n.Kind == "private" {
		n.HostUplinks = nil
		if n.Generation == 0 {
			n.Generation = 1
		}
		return n
	}
	if n.Kind == "shared" {
		n.Source = protocol.LocalBridge(n, host)
	} else {
		n.Uplink, n.Source = protocol.LocalUplink(n, host, master), ""
		if n.Uplink != "" {
			n.Source = protocol.GuestBridge(n.Uplink, n.VLAN)
		}
	}
	n.HostUplinks = nil
	if n.Generation == 0 {
		n.Generation = 1
	}
	return n
}

// registrationUplinkRefusal is the master's admission check of a network-register: a cluster VLAN
// may carry host uplink rows, and a shared network bridges, only for ready members of this cluster.
func registrationUplinkRefusal(s *Store, n protocol.NetworkRegistration) error {
	if len(n.HostUplinks) == 0 && len(n.Bridges) == 0 {
		return nil
	}
	membership, err := Membership(s)
	if err != nil {
		return errors.New("cluster membership is unavailable for a cluster network change")
	}
	if membership.MasterHostID != s.State.HostID {
		return errors.New("only the cluster master may register a cluster network")
	}
	for _, row := range n.HostUplinks {
		if member, ok := clusterMemberByID(membership, row.HostID); !ok || member.Status != "ready" {
			return errors.New("host " + row.HostID + " is not a ready member of this cluster")
		}
	}
	return sharedBridgeHostsRefusal(membership, n.Bridges)
}

func sharedBridgeHostsRefusal(membership protocol.ClusterMembership, rows []protocol.HostBridge) error {
	for _, row := range rows {
		if member, ok := clusterMemberByID(membership, row.HostID); !ok || member.Status != "ready" {
			return errors.New(cmp.Or(member.Hostname, row.HostID) + " isn't a ready member of this cluster")
		}
	}
	return nil
}

// clusterNetworkUser names a VM that uses the network on member, or is moving there: in the master's
// records, in an edit or restore they wait for, or in what the host last reported. It reports false
// while that report is missing. A member recorded behind is held to the VMs it last reported.
func clusterNetworkUser(s *Store, state clusterVMState, membership protocol.ClusterMembership, member protocol.ClusterMember, networkID string) (string, bool) {
	uses := func(vm protocol.VMCreateSpec) bool { return clusterVMUsesResource(vm, "network", networkID) }
	for _, vm := range state.VMs {
		target := vm.PendingMigration != nil && vm.PendingMigration.TargetHostID == member.HostID
		if vm.HostID != member.HostID && !target {
			continue
		}
		if uses(vm.Spec) || target && uses(vm.PendingMigration.Next) ||
			vm.PendingUpdate != nil && uses(vm.PendingUpdate.Next) || vm.PendingRecoveryResultSpec != nil && uses(*vm.PendingRecoveryResultSpec) {
			return cmp.Or(vm.Spec.Name, vm.VMID), true
		}
	}
	if member.HostID == s.State.HostID {
		return "", true
	}
	inventory, ok := state.Inventory[member.HostID]
	if !ok || inventory.HostID != member.HostID || !member.ReplicaAckExcluded && inventory.Generation != membership.Generation {
		return "", false
	}
	for _, vm := range inventory.VMs {
		if uses(vm) {
			return cmp.Or(vm.Name, vm.ID), true
		}
	}
	return "", true
}

// clusterNetworkBridgesRefusal is the master's cluster-wide check of a shared network's new host
// list. A host whose row stays the same is not looked at, so one that is down blocks no edit of the
// others. Core refuses an edit of another generation, and answers a repeated one.
func clusterNetworkBridgesRefusal(s *Store, membership protocol.ClusterMembership, v protocol.ResourceLifecycleRequest) error {
	networks, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(networks, func(n protocol.NetworkRegistration) bool { return n.ID == v.ResourceID && !n.Tombstone })
	if i < 0 || networks[i].Kind != "shared" || protocol.NetworkGeneration(networks[i]) != v.ExpectedGeneration {
		return nil
	}
	current := networks[i].Bridges
	changed := slices.DeleteFunc(slices.Clone(v.Bridges), func(row protocol.HostBridge) bool { return slices.Contains(current, row) })
	if err := sharedBridgeHostsRefusal(membership, changed); err != nil {
		return err
	}
	if err := appsManagementBridgeRefusal(membership, networks, v.ResourceID, changed); err != nil {
		return err
	}
	if !slices.ContainsFunc(current, func(row protocol.HostBridge) bool { return !slices.Contains(v.Bridges, row) }) {
		return nil
	}
	restores, err := restoringHosts(s, membership, v.ResourceID)
	if err != nil {
		return err
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		return errors.New("cluster VM inventory is incomplete")
	}
	for _, row := range current {
		member, ok := clusterMemberByID(membership, row.HostID)
		if slices.Contains(v.Bridges, row) || !ok || member.Status == "ejected" {
			continue
		}
		host := cmp.Or(member.Hostname, member.HostID)
		if slices.Contains(state.Inventory[row.HostID].CloneNetworks, v.ResourceID) {
			return errors.New("A clone on " + host + " uses this network. Wait for it to finish.")
		}
		if restores[row.HostID] {
			return errors.New("A restore on " + host + " uses this network. Wait for it to finish.")
		}
		vm, reported := clusterNetworkUser(s, state, membership, member, v.ResourceID)
		if !reported {
			return errors.New("Waiting for " + host + " to report its VMs. Try again once it is online.")
		}
		if vm != "" {
			return errors.New("VM " + vm + " on " + host + " uses this network. Move it to another network first.")
		}
		if app := appsNetworkUserOn(membership.Apps, v.ResourceID, row.HostID); app != "" {
			return errors.New("Application " + app + " on " + host + " uses this network. Move it to another network first.")
		}
	}
	return nil
}

// clusterNetworkMapRefusal is the master's cluster-wide check of a host uplink change; Core's apply
// checks the journal itself (generation, detection over an existing row). The master's own
// uplink is the network's, and changing or clearing a member's row (or any host's private
// transport) would re-plumb that host's bridge, so it is refused while a VM there uses the network.
func clusterNetworkMapRefusal(s *Store, membership protocol.ClusterMembership, v protocol.ResourceLifecycleRequest) error {
	if v.PrivateBinding != nil {
		binding := *v.PrivateBinding
		member, ok := clusterMemberByID(membership, binding.HostID)
		if !ok || member.Status != "ready" {
			return errors.New("private transport host is not a ready cluster member")
		}
		engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
		networks, err := engine.AppliedNetworks()
		if err != nil {
			return err
		}
		found, changed := false, false
		for _, network := range networks {
			if network.ID == v.ResourceID && !network.Tombstone && network.Kind == "private" && network.Private != nil {
				found = true
				for _, current := range network.Private.Bindings {
					changed = changed || current.HostID == binding.HostID && current != binding
				}
				break
			}
		}
		if !found {
			return errors.New("private network is unavailable")
		}
		// Other hosts update their tunnel peers in place; only a host whose own transport
		// changes rebuilds its bridge, so only that host's VMs block the change.
		if !changed {
			return nil
		}
		clusterVMMu.Lock()
		defer clusterVMMu.Unlock()
		state, err := loadClusterVMs(s)
		if err != nil {
			return errors.New("cluster VM inventory is incomplete")
		}
		if vm, reported := clusterNetworkUser(s, state, membership, member, v.ResourceID); !reported {
			return errors.New("cluster VM inventory is incomplete")
		} else if vm != "" {
			return errors.New("private network transport cannot change while a VM on host " + binding.HostID + " uses the network")
		}
		return nil
	}
	row := *v.HostUplink
	if row.HostID == membership.MasterHostID {
		return errors.New("the cluster master's uplink is the network's own; remove and re-add the network to change it")
	}
	member, ok := clusterMemberByID(membership, row.HostID)
	if !ok || member.Status != "ready" {
		return errors.New("host " + row.HostID + " is not a ready member of this cluster")
	}
	networks, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil {
		return err
	}
	mapped, current := false, ""
	for _, n := range networks {
		if n.ID == v.ResourceID && !n.Tombstone {
			for _, m := range n.HostUplinks {
				if m.HostID == row.HostID {
					mapped, current = true, m.Uplink
				}
			}
		}
	}
	if !mapped || current == row.Uplink {
		return nil
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	// A host recorded behind is held to the VMs it last reported, and takes the new uplink when it returns.
	inventory, reported := state.Inventory[row.HostID]
	if err != nil || !reported || inventory.HostID != row.HostID || !member.ReplicaAckExcluded && inventory.Generation != membership.Generation {
		return errors.New("cluster VM inventory is incomplete; wait for host " + row.HostID + " to report before changing its uplink")
	}
	for _, vm := range inventory.VMs {
		if clusterVMUsesResource(vm, "network", v.ResourceID) {
			return errors.New("network uplink cannot change while used by VM " + vm.ID + " on host " + row.HostID)
		}
	}
	return nil
}

func reconcileClusterNetworksFromMaster(ctx context.Context, s *Store, perNetworkTimeout time.Duration) error {
	if perNetworkTimeout <= 0 {
		return errors.New("cluster network reconciliation timeout is required")
	}
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	if membership.MasterHostID == s.State.HostID {
		return reconcileMasterPrivateNetworks(ctx, s, perNetworkTimeout)
	}
	master, err := ClusterMasterURL(s)
	if err != nil {
		return err
	}
	c, err := ClusterPeerClient(s, master)
	if err != nil {
		return err
	}
	defer c.CloseIdleConnections()
	listCtx, cancelList := context.WithTimeout(ctx, perNetworkTimeout)
	defer cancelList()
	req, err := http.NewRequestWithContext(listCtx, http.MethodGet, strings.TrimRight(master, "/")+strings.TrimSuffix(clusterNetworkPath, "/"), nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("cluster master network list unavailable")
	}
	var networks []protocol.NetworkRegistration
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&networks) != nil {
		return errors.New("invalid cluster master network list")
	}
	// Authoritative-list gate. Absence means "removed" only in a list that arrived whole,
	// in time, and entirely from this cluster; every other shape returns here, before the
	// orphan loop, so a failed list can never tear a member's guest bridge down.
	if err := listCtx.Err(); err != nil {
		return err
	}
	cancelList()
	for _, entry := range networks {
		if entry.ClusterID != s.State.ClusterID || !protocol.IsClusterSharedNetwork(entry) || entry.Tombstone {
			return errors.New("cluster master returned an ineligible network")
		}
	}
	desired := map[string]bool{}
	var last error
	items := make([]string, 0, len(networks))
	for _, entry := range networks {
		items = append(items, entry.ID+":"+strconv.FormatUint(protocol.NetworkGeneration(entry), 10))
	}
	convergenceItems(ctx, items)
	for _, entry := range networks {
		if err := ctx.Err(); err != nil {
			return err
		}
		desired[entry.ID] = true
		convergenceItem(ctx, entry.ID, entry.Name, false)
		work, cancel := context.WithTimeout(ctx, perNetworkTimeout)
		err := reconcileClusterNetwork(work, s, c, master, entry.ID)
		if err == nil {
			err = work.Err()
		}
		cancel()
		convergenceItemDone(ctx, err)
		if err != nil {
			last = err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Removal runs after the listed networks were applied, so a network the master still
	// lists is never removed and re-created within one pass, and one the master dropped is
	// never handed to EnsureAppliedNetwork, which would rebuild its bridge.
	if err := removeOrphanClusterNetworks(ctx, s, desired, perNetworkTimeout); err != nil {
		return err
	}
	return last
}

// removeOrphanClusterNetworks tears down the cluster VLANs this member still holds that the
// master's authoritative list no longer contains. Only a network of the cluster this host is
// currently a member of is eligible: a leftover VLAN from a former cluster is not this
// master's to remove. One refused or failed network never stops the others.
func removeOrphanClusterNetworks(ctx context.Context, s *Store, desired map[string]bool, timeout time.Duration) error {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	applied, err := engine.AppliedNetworks()
	if err != nil {
		return err
	}
	var last error
	for _, entry := range applied {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.Tombstone || desired[entry.ID] || !protocol.IsClusterSharedNetwork(entry) || entry.ClusterID != s.State.ClusterID {
			continue
		}
		convergenceItem(ctx, entry.ID, entry.Name, true)
		// Precheck before Execute, so a persistent refusal writes no journal entry at all:
		// a network a local VM still uses, a bridge Nex cannot prove it created or one with
		// a port attached out of band would otherwise mint one on every probe tick, and a
		// host that never converges would reach the retained-entry cap in about a day.
		if err := engine.CheckNetworkRemoval(ctx, entry.ID); err != nil {
			last = clusterConvergeRefusalf("cluster network %s cannot be removed on this host: %s", entry.ID, err)
			convergenceItemDone(ctx, err)
			continue
		}
		generation := protocol.NetworkGeneration(entry)
		work, cancel := context.WithTimeout(ctx, timeout)
		// An unexpected native failure still journals, but the operation ID is deterministic
		// within the UTC hour, so a stuck teardown replays that one entry's stored failure
		// instead of writing a new file every probe tick, and retries for real next hour.
		err := executeClusterResourceLifecycle(work, engine, protocol.Command{
			OperationID: clusterConvergeOperation("network-remove", entry.ID, generation),
			Kind:        "network-remove",
			ResourceLifecycle: &protocol.ResourceLifecycleRequest{
				Resource: "network", Action: "remove", ResourceID: entry.ID,
				ClusterID: s.State.ClusterID, HostID: s.State.HostID, ExpectedGeneration: generation,
			},
		})
		if err == nil {
			err = work.Err()
		}
		cancel()
		convergenceItemDone(ctx, err)
		if err != nil {
			last = errors.New("cluster network removal did not converge")
		}
	}
	return last
}

// executeClusterResourceLifecycle runs one member-side removal or rename against the local
// Core engine. The member applies the master's decision itself; it is not a Controller
// command, so it is deliberately not routed through the master-only command fence.
func executeClusterResourceLifecycle(ctx context.Context, engine *vmhost.ManagedEngine, cmd protocol.Command) error {
	started := time.Now().UTC()
	result, err := engine.Execute(ctx, cmd, nil)
	if err != nil {
		return err
	}
	if result.Status != "succeeded" {
		detail := result.Error
		if detail == "" {
			detail = cmd.Kind + " did not succeed"
		}
		if result.ObservedAt.Before(started) {
			return clusterReplayedFailure{at: result.ObservedAt, detail: detail}
		}
		return errors.New(detail)
	}
	return nil
}

func reconcileClusterNetwork(ctx context.Context, s *Store, c *http.Client, masterURL, networkID string) error {
	network, err := fetchClusterNetwork(ctx, s, c, masterURL, networkID, nil)
	if err != nil {
		return err
	}
	if network.Kind == "private" {
		access := protocol.ClusterNetworkAccess{NetworkID: network.ID, HostID: s.State.HostID, Generation: network.Generation, State: "unknown", ObservedAt: time.Now().UTC()}
		membership, membershipErr := Membership(s)
		if membershipErr != nil || network.Private == nil {
			return errors.New("private network membership is unavailable")
		}
		access.MembershipGeneration = membership.Generation
		access.EffectiveMTU = network.Private.MTU
		access.EndpointDigest, membershipErr = privateEndpointDigest(*network.Private, network.Generation, membership.Generation)
		if membershipErr != nil {
			return membershipErr
		}
		if err := applyClusterNetwork(ctx, s, network); err != nil {
			access.Error = err.Error()
			_ = postClusterNetworkAccess(ctx, c, masterURL, network.ID, access)
			return err
		}
		access.Error = "awaiting private network path verification"
		// The master, not the member, verifies paths; a posted access is this host's convergence.
		return postClusterNetworkAccess(ctx, c, masterURL, network.ID, access)
	}
	if network.Kind != "shared" && network.Uplink == "" {
		// No uplink is mapped for this host yet: detect it, and once the master has journalled
		// the row, read the network again so it converges in this same pass.
		if err = detectClusterUplink(ctx, s, c, masterURL, network); err == nil {
			if network, err = fetchClusterNetwork(ctx, s, c, masterURL, networkID, nil); err == nil && network.Uplink == "" {
				err = clusterConvergeRefusalf("no uplink mapped on this host for VLAN %d; detecting", network.VLAN)
			}
		}
		if err != nil {
			_ = postClusterNetworkAccess(ctx, c, masterURL, networkID, protocol.ClusterNetworkAccess{
				NetworkID: networkID, HostID: s.State.HostID, Generation: network.Generation, ObservedAt: time.Now().UTC(), Error: err.Error(),
			})
			return err
		}
	}
	access := protocol.ClusterNetworkAccess{
		NetworkID: network.ID, HostID: s.State.HostID, Generation: network.Generation, ObservedAt: time.Now().UTC(),
	}
	err = applyClusterNetwork(ctx, s, network)
	if network.Kind == "shared" {
		if network.Source == "" {
			// This host only holds the record, so it has no access to report.
			return err
		}
		if err == nil {
			err = checkSharedBridge(ctx, s, c, masterURL, network)
		}
		if errors.Is(err, errSharedBridgeUntested) {
			access.ObservedAt, access.Error = time.Time{}, clusterNetworkAccessAwaiting
			return postClusterNetworkAccess(ctx, c, masterURL, network.ID, access)
		}
	}
	if err != nil {
		// A replayed journal result is not an observation: this pass did not evaluate the
		// condition, so stamping it with this pass's clock would show the master a failure
		// nobody checked as freshly seen. Leave the member's last real observation standing.
		var replayed clusterReplayedFailure
		if errors.As(err, &replayed) {
			return err
		}
		access.Error = err.Error()
		_ = postClusterNetworkAccess(ctx, c, masterURL, network.ID, access)
		return err
	}
	// Both paths only get here once the bridge and its port were observed present on this host,
	// so the reported uplink is an observation, not a journal claim.
	access.Bridge = network.Source
	access.UplinkPresent = true
	return postClusterNetworkAccess(ctx, c, masterURL, network.ID, access)
}

// fetchClusterNetwork reads one network as the master resolves it for this host.
func fetchClusterNetwork(ctx context.Context, s *Store, c *http.Client, masterURL, networkID string, query url.Values) (protocol.NetworkRegistration, error) {
	var network protocol.NetworkRegistration
	if networkID == "" || strings.ContainsAny(networkID, "/\\") {
		return network, errors.New("invalid cluster network ID")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(masterURL, "/")+clusterNetworkPath+networkID, nil)
	if err != nil {
		return network, err
	}
	req.URL.RawQuery = query.Encode()
	resp, err := c.Do(req)
	if err != nil {
		return network, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return network, errors.New("cluster master refused network reconciliation")
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&network) != nil {
		return network, errors.New("invalid cluster network response")
	}
	if network.ID != networkID || network.ClusterID != s.State.ClusterID || !protocol.IsClusterSharedNetwork(network) {
		return network, errors.New("cluster network response does not match membership")
	}
	network.HostID = s.State.HostID
	network.Generation = protocol.NetworkGeneration(network)
	network.MemberAccess, network.HostUplinks, network.OperationID, network.Status, network.Error = nil, nil, "", "", ""
	return network, nil
}

func applyClusterNetworkNative(ctx context.Context, s *Store, network protocol.NetworkRegistration) error {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	ctx = vmhost.WithPrivateNetworkBondGuard(ctx, engine, currentPrivateBondAdmission(s, s.State.HostID))
	if network.Kind == "shared" {
		ctx = vmhost.WithMasterNetwork(ctx)
	}
	applied, err := engine.AppliedNetworks()
	if err != nil {
		return err
	}
	for _, current := range applied {
		if current.ID != network.ID || current.Tombstone {
			continue
		}
		if network.Kind == "private" {
			if current.Kind != "private" || current.Source != network.Source || current.Private == nil || network.Private == nil || current.Private.VNI != network.Private.VNI || current.Private.MTU != network.Private.MTU {
				return clusterConvergeRefusalf("private network %s changed identity or MTU", network.ID)
			}
			from, to := protocol.NetworkGeneration(current), protocol.NetworkGeneration(network)
			if from > to {
				return clusterConvergeRefusalf("private network generation is ahead of the master")
			}
			rows := privateBindingChanges(current.Private.Bindings, network.Private.Bindings)
			if uint64(len(rows)) > to-from || (from == to && (current.Name != network.Name || !reflect.DeepEqual(current.Private, network.Private))) {
				return clusterConvergeRefusalf("private network configuration does not match its generation")
			}
			for generation := from; generation < to; generation++ {
				request := &protocol.ResourceLifecycleRequest{Resource: "network", Action: "update", ResourceID: current.ID, ClusterID: s.State.ClusterID, HostID: s.State.HostID, ExpectedGeneration: generation, Name: network.Name}
				kind := "network-update"
				if len(rows) > 0 {
					request.Action, request.Name, request.PrivateBinding = "map", "", &rows[0]
					rows = rows[1:]
					kind = "network-map"
				}
				if request.PrivateBinding != nil && request.PrivateBinding.Interface == "" {
					membership, err := Membership(s)
					member, known := clusterMemberByID(membership, request.PrivateBinding.HostID)
					if err == nil && known && member.Status == "ejected" && member.HostID != s.State.HostID {
						command := vmhost.PrivatePeerRetirementCommand(current, member.HostID, generation)
						result, err := engine.ExecutePrivatePeerRetirement(ctx, command, func() (func(), error) {
							clusterPeerMu.Lock()
							state, err := loadClusterPeer(s)
							if err != nil || state.Membership.Valid() != nil || state.Membership.ClusterID != s.State.ClusterID || state.Membership.MasterHostID == s.State.HostID {
								clusterPeerMu.Unlock()
								return nil, errors.New("cluster membership is unavailable")
							}
							ejected, ok := clusterMemberByID(state.Membership, member.HostID)
							if !ok || ejected.Status != "ejected" || state.Membership.Generation != membership.Generation {
								clusterPeerMu.Unlock()
								return nil, errors.New("private peer revocation changed")
							}
							return clusterPeerMu.Unlock, nil
						})
						if err != nil {
							return err
						}
						if result.Status != "succeeded" {
							return errors.New(result.Error)
						}
						continue
					}
				}
				if err := executeClusterResourceLifecycle(ctx, engine, protocol.Command{OperationID: clusterConvergeOperation(kind, current.ID, generation), Kind: kind, ResourceLifecycle: request}); err != nil {
					return err
				}
			}
			return engine.EnsurePrivateNetwork(ctx, network.ID)
		}
		steps, remap, err := clusterNetworkRenameSteps(current, network)
		if err != nil {
			return err
		}
		if network.Kind == "shared" && current.Source != "" && current.Source != network.Source {
			if err = engine.CheckSharedNetworkEdit(current.ID, network.Bridges); err != nil {
				return clusterConvergeRefusalf("%s", err)
			}
		}
		// The master mapped this host to another NIC. Refuse before any step while a local VM
		// uses the network or the target uplink cannot carry the desired MTU, so a refusal on
		// every pass journals nothing.
		if remap {
			if err = engine.CheckLocalUplinkRemap(current.ID, network.Uplink); err != nil {
				return clusterConvergeRefusalf("%s", err)
			}
			if network.MTU != 0 {
				if err = vmhost.CheckNetworkApply(network); err != nil {
					return clusterConvergeRefusalf("%s", err)
				}
			}
		} else if network.MTU != 0 && current.MTU != network.MTU {
			// Precheck uplink MTU before journalling a network-update so an operator raising the
			// host uplink MTU converges on the next probe tick instead of waiting an hour.
			if err = vmhost.CheckNetworkApply(network); err != nil {
				return clusterConvergeRefusalf("%s", err)
			}
		}
		for ; steps > 0; steps-- {
			generation := protocol.NetworkGeneration(current)
			request := &protocol.ResourceLifecycleRequest{
				Resource: "network", Action: "update", ResourceID: current.ID,
				ClusterID: s.State.ClusterID, HostID: s.State.HostID,
				ExpectedGeneration: generation, Name: network.Name, Bridges: network.Bridges,
			}
			if remap {
				// Remap onto the new uplink first so any subsequent MTU increase applies against
				// the new NIC instead of failing on the old NIC's smaller MTU.
				request.Action, request.Name = "map", ""
				request.HostUplink = &protocol.HostUplink{HostID: s.State.HostID, Uplink: network.Uplink, Method: "manual"}
				started := time.Now().UTC()
				result, err := engine.ExecuteLocalUplinkRemap(ctx, protocol.Command{
					OperationID:       clusterConvergeOperation("network-map", current.ID, generation),
					Kind:              "network-map",
					ResourceLifecycle: request,
				})
				if err != nil {
					return err
				}
				if result.Status != "succeeded" {
					// The hour-pinned operation ID replays a stored failure on later passes.
					if result.ObservedAt.Before(started) {
						return clusterReplayedFailure{at: result.ObservedAt, detail: result.Error}
					}
					return errors.New(result.Error)
				}
				current.Uplink, current.Source = network.Uplink, network.Source
				current.Generation = generation + 1
				remap = false
				continue
			}
			if current.MTU != network.MTU {
				mtu := network.MTU
				request.MTU = &mtu
			}
			if err = executeClusterResourceLifecycle(ctx, engine, protocol.Command{
				OperationID:       clusterConvergeOperation("network-update", current.ID, generation),
				Kind:              "network-update",
				ResourceLifecycle: request,
			}); err != nil {
				return err
			}
			if request.MTU != nil {
				current.MTU = *request.MTU
			}
			current.Name, current.Generation = network.Name, generation+1
		}
		if network.Kind == "shared" {
			return nil // Nothing to rebuild: checkSharedBridge observes the bridge.
		}
		// A journal match is not an observation. Confirm the bridge is still there
		// and rebuild it when it was removed out of band; Execute cannot be reused
		// because the network's resource ID stays reserved by this entry.
		return engine.EnsureAppliedNetwork(ctx, current.ID)
	}
	// Execute reserves removed IDs permanently. If a restored master lists one again,
	// refuse before journaling and tell the operator how to recover.
	removed, err := engine.NetworkRemoved(network.ID)
	if err != nil {
		return err
	}
	if removed {
		membership, membershipErr := Membership(s)
		if membershipErr != nil {
			return membershipErr
		}
		command := protocol.Command{OperationID: clusterConvergeOperation("network-apply", network.ID, network.Generation), Kind: "network-register", Network: &network}
		allowed, grantErr := engine.EjectCleanupReapplyAvailable(command, s.State.ClusterID, s.State.HostID, membership.Generation)
		if grantErr != nil {
			return clusterConvergeRefusalf("cluster network %s cannot be reapplied: %s", network.ID, grantErr)
		}
		if !allowed {
			return clusterConvergeRefusalf("cluster network %s was removed on this host and is listed again by the master; remove it on the master and add it again", network.ID)
		}
		if err := clusterNetworkApplyRefusal(network); err != nil {
			return err
		}
		result, executeErr := engine.ExecuteEjectCleanupReapply(ctx, command, s.State.ClusterID, s.State.HostID, membership.Generation)
		if executeErr != nil {
			return executeErr
		}
		if result.Status != "succeeded" {
			return errors.New(result.Error)
		}
		return nil
	}
	// Check missing or unsuitable uplinks before Execute so the next tick can retry
	// without replaying a journaled failure for the rest of the hour.
	if err := clusterNetworkApplyRefusal(network); err != nil {
		return err
	}
	started := time.Now().UTC()
	result, err := engine.Execute(ctx, protocol.Command{OperationID: clusterConvergeOperation("network-apply", network.ID, network.Generation), Kind: "network-register", Network: &network}, nil)
	if err != nil {
		return err
	}
	if result.Status != "succeeded" {
		detail := result.Error
		if detail == "" {
			detail = "cluster network apply did not succeed"
		}
		// An older result means Execute replayed this hour's entry rather than attempting
		// the apply again; the caller must not report it as a new observation.
		if result.ObservedAt.Before(started) {
			return clusterReplayedFailure{at: result.ObservedAt, detail: detail}
		}
		return errors.New(detail)
	}
	return nil
}

func privateBindingChanges(current, desired []protocol.PrivateBinding) []protocol.PrivateBinding {
	rows := map[string]protocol.PrivateBinding{}
	for _, row := range current {
		rows[row.HostID] = protocol.PrivateBinding{HostID: row.HostID}
	}
	for _, row := range desired {
		rows[row.HostID] = row
	}
	var changes []protocol.PrivateBinding
	for host, next := range rows {
		index := slices.IndexFunc(current, func(row protocol.PrivateBinding) bool { return row.HostID == host })
		if index < 0 || current[index] != next {
			changes = append(changes, next)
		}
	}
	slices.SortFunc(changes, func(a, b protocol.PrivateBinding) int { return strings.Compare(a.HostID, b.HostID) })
	return changes
}

// clusterNetworkApplyRefusal checks private transport or VLAN prerequisites without writing
// a journal entry. Native apply still checks conditions such as host addresses on the uplink
// and unreadable host configuration under the hourly operation ID.
func clusterNetworkApplyRefusal(n protocol.NetworkRegistration) error {
	if n.Kind == "private" {
		if n.Private == nil {
			return clusterConvergeRefusalf("private network configuration is missing")
		}
		if !slices.ContainsFunc(n.Private.Bindings, func(binding protocol.PrivateBinding) bool { return binding.HostID == n.HostID }) {
			return nil
		}
		if err := vmhost.CheckPrivateTransport(*n.Private, n.HostID); err != nil {
			return clusterConvergeRefusalf("%s", err)
		}
		return nil
	}
	if n.Kind == "shared" {
		if err := protocol.ValidateSharedNetwork(n); err != nil {
			return clusterConvergeRefusalf("%s", err)
		}
		return nil
	}
	if err := protocol.ValidateVLAN(n); err != nil {
		return clusterConvergeRefusalf("cluster network %s is not a valid VLAN registration: %s", n.ID, err)
	}
	if err := vmhost.CheckNetworkApply(n); err != nil {
		return clusterConvergeRefusalf("%s", err)
	}
	return nil
}

// clusterNetworkRenameSteps says how many lifecycle steps this member owes for a cluster VLAN it
// already holds. A rename, or a map that changed another host's row, moves only the name and
// generation, so the member reaches the master's generation and reports that generation as its
// access; Core advances a generation by exactly one per step, so a member several steps behind
// steps through them instead of claiming the master's generation it never applied. A changed
// uplink is the master mapping this host to another NIC: remap says the last step moves the
// local bridge, which the caller refuses while a local VM uses it. A changed VLAN, or a
// changed uplink with no new generation behind it, is refused. Every step of a shared network
// carries the master's whole host list.
func clusterNetworkRenameSteps(current, desired protocol.NetworkRegistration) (uint64, bool, error) {
	local, master := protocol.NetworkGeneration(current), protocol.NetworkGeneration(desired)
	if current.Kind == "shared" && desired.Kind == "shared" {
		if master > local {
			return master - local, false, nil
		}
		// A member ahead of a newly promoted master keeps its newer list, but not a bridge of its
		// own the master does not know of.
		if current.Source != desired.Source || master == local && (current.Name != desired.Name || !slices.Equal(current.Bridges, desired.Bridges)) {
			return 0, false, clusterConvergeRefusalf("cluster network %s configuration does not match its generation", desired.ID)
		}
		return 0, false, nil
	}
	remap := current.Uplink != desired.Uplink
	if current.Kind != desired.Kind || current.VLAN != desired.VLAN || (!remap && current.Source != desired.Source) || (remap && master <= local) {
		return 0, false, fmt.Errorf("cluster network %s changed uplink or VLAN; remove and re-add it", desired.ID)
	}
	if master <= local {
		if master == local && current.MTU != desired.MTU {
			return 0, false, fmt.Errorf("cluster network %s configuration does not match its generation", desired.ID)
		}
		return 0, false, nil
	}
	steps := master - local
	if remap && steps == 1 && current.MTU != desired.MTU {
		return 0, false, fmt.Errorf("cluster network %s configuration does not match its generation", desired.ID)
	}
	return steps, remap, nil
}

func postClusterNetworkAccess(ctx context.Context, c *http.Client, masterURL, networkID string, access protocol.ClusterNetworkAccess) error {
	b, err := json.Marshal(access)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(masterURL, "/")+clusterNetworkPath+networkID+"/access", strings.NewReader(string(b)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return errors.New("cluster master refused network access report")
	}
	return nil
}

// clusterConvergeStatus records the outcome of the last cluster network and media converge pass
// per store. Without it a member's converge errors are discarded, so a host whose VLAN or
// shared ISO never materialized looks healthy. It mirrors cluster storage reconciliation.
var clusterConvergeStatus = struct {
	sync.Mutex
	byDir map[string]map[string]clusterReconcileObservation
}{byDir: map[string]map[string]clusterReconcileObservation{}}

const clusterNetworkConvergeCheck = "cluster-network-reconciliation"

// clusterConvergeRefusal is a converge failure this member decided for itself. Its detail is
// built here from this cluster's own resource and VM identifiers and is bounded, so it can be
// reported in the host check; remote text never becomes one.
type clusterConvergeRefusal struct{ detail string }

func (e clusterConvergeRefusal) Error() string { return e.detail }

func clusterConvergeRefusalf(format string, args ...any) error {
	detail := fmt.Sprintf(format, args...)
	if len(detail) > 200 {
		detail = detail[:200]
	}
	return clusterConvergeRefusal{detail: detail}
}

// clusterReplayedFailure is a failure the managed journal replayed for an operation ID this pass
// did not attempt again. It is a stored result, not an observation, so the member reports the
// converge outcome from it but never re-stamps the master's member row with this pass's clock.
type clusterReplayedFailure struct {
	at     time.Time
	detail string
}

func (e clusterReplayedFailure) Error() string { return e.detail }

// clusterJournalIncomplete is what a peer list answers with when this host cannot read its own
// journal whole. It is a fixed string: it names no file and carries nothing from the journal.
const clusterJournalIncomplete = "cluster resource list unavailable: managed journal is incomplete"

// clusterConvergeNow is the clock the operation ID below is pinned to. Tests simulate a day.
var clusterConvergeNow = time.Now

// clusterConvergeOperation names a member-side converge operation deterministically within the
// current UTC hour. A converge pass runs every probe tick, so a salted ID would write one
// journal entry per tick for an operation that keeps failing and reach the engine's
// retained-entry cap within a day, after which every managed operation on the host fails.
// Replaying the hour's ID returns the stored failure without repeating any effect; the next
// hour's ID retries for real. It is the backstop for a failure no precheck saw coming, and
// bounds one persistently failing resource to 24 journal entries a day; a cause a precheck
// can evaluate is refused before Execute, journals nothing and retries on the next tick.
func clusterConvergeOperation(action, id string, generation uint64) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(action+"\x00"+id+"\x00"+strconv.FormatUint(generation, 10)+"\x00"+clusterConvergeNow().UTC().Format("2006-01-02T15"))))
}

func recordClusterConverge(s *Store, name string, err error) {
	clusterConvergeStatus.Lock()
	defer clusterConvergeStatus.Unlock()
	if clusterConvergeStatus.byDir[s.dir] == nil {
		clusterConvergeStatus.byDir[s.dir] = map[string]clusterReconcileObservation{}
	}
	clusterConvergeStatus.byDir[s.dir][name] = clusterReconcileObservation{at: time.Now().UTC(), err: err}
}

// ClusterConvergeChecks reports this member's last cluster network converge pass.
// Only a member converges, and the reported error is an outcome word, never remote text.
func ClusterConvergeChecks(s *Store) []protocol.Check {
	membership, err := Membership(s)
	if err != nil {
		return nil
	}
	if membership.MasterHostID == s.State.HostID {
		now := time.Now().UTC()
		return []protocol.Check{{Name: clusterNetworkConvergeCheck, Status: "healthy", Freshness: "fresh", ObservedAt: now}}
	}
	clusterConvergeStatus.Lock()
	observed := map[string]clusterReconcileObservation{}
	for name, o := range clusterConvergeStatus.byDir[s.dir] {
		observed[name] = o
	}
	clusterConvergeStatus.Unlock()
	out := []protocol.Check{}
	for _, name := range []string{clusterNetworkConvergeCheck} {
		o, ok := observed[name]
		switch {
		case !ok:
			out = append(out, protocol.Check{Name: name, Status: "unknown", Freshness: "unknown", ObservedAt: time.Now().UTC(), Error: "Waiting for this host's first network sync with the cluster master."})
		case time.Since(o.at) > 2*time.Minute:
			out = append(out, protocol.Check{Name: name, Status: "unknown", Freshness: "stale", ObservedAt: o.at, Error: "No recent report from this member."})
		case o.err != nil:
			message := "The last attempt failed"
			if errors.Is(o.err, context.DeadlineExceeded) {
				message = "The last attempt timed out"
			}
			if errors.Is(o.err, context.Canceled) {
				message = "The last attempt was cancelled"
			}
			// A removal this member refused is its own bounded decision, and the operator
			// cannot act on it without the resource and VM it names.
			var refusal clusterConvergeRefusal
			if errors.As(o.err, &refusal) {
				message += ": " + refusal.detail
			} else {
				message += "."
			}
			out = append(out, protocol.Check{Name: name, Status: "failed", Freshness: "fresh", ObservedAt: o.at, Error: message})
		default:
			out = append(out, protocol.Check{Name: name, Status: "healthy", Freshness: "fresh", ObservedAt: o.at})
		}
	}
	return out
}

// ClearClusterConvergeStatusForTest resets process-local converge observations.
func ClearClusterConvergeStatusForTest(s *Store) {
	clusterConvergeStatus.Lock()
	defer clusterConvergeStatus.Unlock()
	delete(clusterConvergeStatus.byDir, s.dir)
}

// ClearClusterNetworkAccessForTest resets process-local network access observations.
func ClearClusterNetworkAccessForTest(s *Store) {
	clusterNetworkMu.Lock()
	defer clusterNetworkMu.Unlock()
	delete(clusterNetworkAccess, s.dir)
	delete(privateNetworkReconciled, s.dir)
}
