// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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

const clusterCPUPath = "/api/v1/cluster/cpu/"
const clusterCPULimit = 128 * 1024

var clusterHostCPU = vmhost.NativeHostCPU
var clusterNativeBaseline = vmhost.NativeCPUBaseline
var clusterNativeCrossVendorBaseline = vmhost.NativeCrossVendorCPUBaseline
var clusterNativeCompare = vmhost.NativeCPUCompare
var clusterExpandedGuestCPU = vmhost.NativeExpandedGuestCPU
var clusterMigrationHostVendor = clusterHostCPUVendor

type clusterCPUObservation struct {
	Generation uint64 `json:"generation"`
	Machine    string `json:"machine"`
	CPU        string `json:"cpu"`
}
type clusterCPUComparison struct {
	Generation uint64                `json:"generation"`
	Machine    string                `json:"machine"`
	Model      string                `json:"model"`
	Features   []protocol.CPUFeature `json:"features"`
}

func clusterCPUMachine(machine string) bool { return machine == "q35" || machine == "pc" }

// clusterCPUCache is a transient observation, never authoritative cluster state. There is one per Core
// state directory, because the monitor, the peer handler and the command worker each build their
// own Store for the same host.
type clusterCPUCache struct {
	mu         sync.Mutex
	running    chan struct{}
	membership protocol.ClusterMembership
	baseline   protocol.CPUBaseline
}

var clusterCPUCaches sync.Map // state directory -> *clusterCPUCache

func clusterCPUCacheOf(s *Store) *clusterCPUCache {
	cache, _ := clusterCPUCaches.LoadOrStore(s.dir, &clusterCPUCache{})
	return cache.(*clusterCPUCache)
}

// ClusterCPUProbe reports an observation, never a durable cluster policy. Selecting it
// freezes its model/features in the normal Core-owned VM definition.
func ClusterCPUProbe(s *Store) Probe {
	return func(ctx context.Context) (any, error) {
		result, err := cachedClusterCPUBaseline(ctx, s, "q35")
		if err != nil {
			return protocol.CPUBaseline{Machine: "q35", Error: "Cluster CPU baseline unavailable: " + err.Error()}, nil
		}
		return result, nil
	}
}

// The monitor and peer handler share one bounded cache, so each member's monitor
// does not repeat the entire cluster discovery. Waiting callers remain cancellable.
func cachedClusterCPUBaseline(ctx context.Context, s *Store, machine string) (protocol.CPUBaseline, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cache := clusterCPUCacheOf(s)
	for {
		if err := ctx.Err(); err != nil {
			return protocol.CPUBaseline{}, err
		}
		membership, err := Membership(s)
		if err != nil {
			return protocol.CPUBaseline{}, err
		}
		cache.mu.Lock()
		ttl := 30 * time.Second
		if len(cache.baseline.ExcludedMembers) > 0 {
			ttl = 5 * time.Second // a host that was down may be back soon
		}
		if reflect.DeepEqual(cache.membership, membership) && cache.baseline.Machine == machine && !cache.baseline.ObservedAt.IsZero() && time.Since(cache.baseline.ObservedAt) < ttl {
			result := cache.baseline
			result.Features = append([]protocol.CPUFeature(nil), result.Features...)
			cache.mu.Unlock()
			return result, nil
		}
		if cache.running != nil {
			done := cache.running
			cache.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return protocol.CPUBaseline{}, ctx.Err()
			}
		}
		cache.running = make(chan struct{})
		cache.mu.Unlock()
		result, err := discoverClusterCPUBaseline(ctx, s, membership, machine)
		if err == nil {
			err = ctx.Err()
		}
		cache.mu.Lock()
		if err == nil {
			cache.membership, cache.baseline = membership, result
		}
		close(cache.running)
		cache.running = nil
		cache.mu.Unlock()
		result.Features = append([]protocol.CPUFeature(nil), result.Features...)
		return result, err
	}
}

func validClusterCPUDefinition(b protocol.CPUBaseline) bool {
	return protocol.ValidCPUModel(b.Model) && b.Model != "host-model" && b.Model != "host-passthrough" && b.Model != "max" && len(b.Features) > 0 && protocol.ValidateCPUFeatures(b.Model, b.Features) == nil && protocol.ValidateCPUVendor(b.Model, b.VendorID) == nil
}

func discoverClusterCPUBaseline(ctx context.Context, s *Store, membership protocol.ClusterMembership, machine string) (protocol.CPUBaseline, error) {
	var result protocol.CPUBaseline
	var err error
	if membership.MasterHostID == s.State.HostID {
		result, err = clusterCPUBaseline(ctx, s, machine)
	} else {
		var endpoint string
		endpoint, err = ClusterMasterURL(s)
		if err == nil {
			err = clusterCPURequest(ctx, s, endpoint, "", http.MethodGet, "baseline?machine="+machine+"&generation="+strconv.FormatUint(membership.Generation, 10), nil, &result)
		}
		if err == nil && (result.Error != "" || result.Generation != membership.Generation || !validClusterCPUDefinition(result) || result.Machine != machine || result.MemberCount < 1 || result.MemberCount > 64 || result.ObservedAt.IsZero() || time.Since(result.ObservedAt) > 30*time.Second || result.ObservedAt.After(time.Now().Add(5*time.Second))) {
			err = errors.New("master returned an unavailable or stale CPU baseline")
		}
	}
	current, currentErr := Membership(s)
	if err == nil && (currentErr != nil || !reflect.DeepEqual(membership, current)) {
		err = errors.New("cluster membership changed during CPU discovery")
	}
	return result, err
}

// errClusterCPUPeerUnreachable means the peer did not answer at all, as when it is powered off: the
// connection could not be made or timed out. A peer that answers with an error, fails TLS
// verification, or a request cancelled by the caller is not unreachable.
var errClusterCPUPeerUnreachable = errors.New("CPU peer is unreachable")

func clusterCPUPeerDidNotAnswer(ctx context.Context, err error) bool {
	var op *net.OpError
	var netErr net.Error
	return ctx.Err() == nil && (errors.As(err, &op) && op.Op == "dial" || errors.As(err, &netErr) && netErr.Timeout())
}

func clusterCPURequest(ctx context.Context, s *Store, endpoint, memberID, method, operation string, body, result any) error {
	var client *http.Client
	var err error
	if memberID == "" {
		client, err = ClusterPeerClient(s, endpoint)
	} else {
		client, err = ClusterMemberPeerClient(s, endpoint, memberID)
	}
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	var data []byte
	if body != nil {
		data, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint+clusterCPUPath+operation, bytes.NewReader(data))
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(req)
	if err != nil {
		if clusterCPUPeerDidNotAnswer(ctx, err) {
			return errClusterCPUPeerUnreachable
		}
		return errors.New("CPU peer request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("CPU peer refused %s (HTTP %d)", strings.Split(operation, "?")[0], response.StatusCode)
	}
	if result == nil {
		return nil
	}
	data, err = io.ReadAll(io.LimitReader(response.Body, clusterCPULimit+1))
	if err != nil || len(data) > clusterCPULimit {
		return errors.New("invalid CPU peer response size")
	}
	if err = json.Unmarshal(data, result); err != nil {
		return errors.New("invalid CPU peer response")
	}
	return nil
}

func clusterCPUVendor(cpu string) (string, error) {
	var definition struct {
		XMLName xml.Name `xml:"cpu"`
		Vendor  string   `xml:"vendor"`
	}
	if len(cpu) > 65536 || xml.Unmarshal([]byte(cpu), &definition) != nil || strings.TrimSpace(definition.Vendor) == "" {
		return "", errors.New("member CPU vendor could not be established")
	}
	return strings.TrimSpace(definition.Vendor), nil
}

// clusterMemberCPU is a member's native host CPU, observed by the master under membership.
func clusterMemberCPU(ctx context.Context, s *Store, membership protocol.ClusterMembership, member protocol.ClusterMember, machine string) (clusterCPUObservation, error) {
	if member.HostID == s.State.HostID {
		cpu, err := clusterHostCPU(ctx, machine)
		return clusterCPUObservation{Generation: membership.Generation, Machine: machine, CPU: cpu}, err
	}
	var observation clusterCPUObservation
	if member.PeerOrigin == "" {
		return observation, errors.New("member CPU endpoint is unknown")
	}
	if err := clusterCPURequest(ctx, s, member.PeerOrigin, member.HostID, http.MethodGet, "capabilities?machine="+machine+"&generation="+strconv.FormatUint(membership.Generation, 10), nil, &observation); err != nil {
		return observation, err
	}
	if observation.Generation != membership.Generation || observation.Machine != machine {
		return observation, errors.New("member CPU observation has a different generation or machine")
	}
	return observation, nil
}

// clusterHostCPUVendor is the CPU vendor of cluster host hostID, as its libvirt names it.
func clusterHostCPUVendor(ctx context.Context, s *Store, membership protocol.ClusterMembership, hostID string) (string, error) {
	member, ok := clusterMemberByID(membership, hostID)
	if !ok {
		return "", errors.New("host " + hostID + " is not a cluster member")
	}
	observation, err := clusterMemberCPU(ctx, s, membership, member, "q35")
	if err != nil {
		return "", err
	}
	return clusterCPUVendor(observation.CPU)
}

// lastClusterCPUBaseline is the last cluster CPU baseline this host discovered for its current
// membership, without asking any host: the monitor refreshes it, and the members' CPU vendors
// change only with membership.
func lastClusterCPUBaseline(s *Store) (protocol.CPUBaseline, bool) {
	membership, err := Membership(s)
	if err != nil {
		return protocol.CPUBaseline{}, false
	}
	cache := clusterCPUCacheOf(s)
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.baseline.ObservedAt.IsZero() || !reflect.DeepEqual(cache.membership, membership) {
		return protocol.CPUBaseline{}, false
	}
	return cache.baseline, true
}

// Cross-vendor discovery restates each host as qemu64 before comparing the full
// definition. A vendor-specific named model is not made portable by changing its vendor.
func clusterVMCrossVendorCPU(cpu protocol.VMCPU) bool {
	if cpu.Model == "qemu64" {
		return true
	}
	version, ok := strings.CutPrefix(cpu.Model, "qemu64-v")
	if !ok || version == "" || version[0] < '1' || version[0] > '9' {
		return false
	}
	for _, digit := range version[1:] {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

// The native managed journal owns this substep; it is not a Controller operation.
func isClusterCPUVendorPinID(id string) bool {
	hash, ok := strings.CutPrefix(id, "cpu-vendor-")
	if !ok || len(hash) != 53 {
		return false
	}
	for _, digit := range hash {
		if !(digit >= '0' && digit <= '9' || digit >= 'a' && digit <= 'f') {
			return false
		}
	}
	return true
}

// ClusterVMCPUPin fits the CPU before a cold start because libvirt cannot change it live.
// On mixed Intel and AMD clusters, generic qemu64 uses the baseline vendor. Named CPUs
// keep their vendor. Fixed CPUs disable unsupported features until all hosts support them.
// A missing baseline skips new changes without waiting on peers. Retries reuse the start's
// derived update ID. Inventory reports local edits, but shared edits need master confirmation
// before start.
func ClusterVMCPUPin(ctx context.Context, s *Store, cmd protocol.Command) (protocol.Command, bool) {
	if cmd.Kind != "vm-power" || cmd.Power == nil || cmd.Power.Action != "start" {
		return cmd, false
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	operationID := clusterCPUVendorPinOperationID(cmd.OperationID)
	if pin, found := engine.JournaledCommand(operationID); found && clusterCPUVendorPinMatchesStart(pin, cmd) {
		if confirmed, err := engine.VMUpdateClusterConfirmed(pin); err != nil || !confirmed {
			return pin, true
		}
	}
	// A different start (including one after Core restarts without a cached
	// baseline) must finish the applied pin, not mistake its populated vendor for a receipt.
	if pin, found := latestClusterCPUVendorPin(ctx, engine, cmd); found {
		if confirmed, err := engine.VMUpdateClusterConfirmed(pin); err != nil || !confirmed {
			return pin, true
		}
	}
	baseline, ok := lastClusterCPUBaseline(s)
	fits := len(baseline.Features) > 0 && len(baseline.ExcludedMembers) == 0
	if !ok || baseline.Error != "" || baseline.VendorID != protocol.GuestCPUVendorIntel && !fits {
		return cmd, false
	}
	v, _, err := clusterSharedVM(ctx, s, cmd)
	if err != nil || v.ID == "" {
		return cmd, false
	}
	next := v
	if baseline.VendorID == protocol.GuestCPUVendorIntel && v.CPU.VendorID == "" && clusterVMCrossVendorCPU(v.CPU) {
		next.CPU.VendorID = baseline.VendorID
	}
	next.CPU, _ = clusterFitCPU(next.CPU, baseline)
	if reflect.DeepEqual(next.CPU, v.CPU) {
		return cmd, false
	}
	if state, err := vmhost.ManagedVMState(ctx, v.ID); err != nil || state != "shut off" {
		return cmd, false
	}
	next.Revision, next.StartAfterCreate = v.Revision+1, false
	pin := protocol.Command{OperationID: operationID, Kind: "vm-update", VM: &next}
	if vmhost.ValidateManagedCommand(pin) != nil {
		return cmd, false
	}
	return pin, true
}

func clusterCPUVendorPinOperationID(parent string) string {
	sum := sha256.Sum256([]byte(parent))
	return "cpu-vendor-" + hex.EncodeToString(sum[:])[:53]
}

func clusterCPUVendorPinMatchesStart(pin, start protocol.Command) bool {
	return pin.Kind == "vm-update" && pin.VM != nil && pin.VM.ID == start.Power.VMID &&
		pin.VM.ClusterID == start.Power.ClusterID && pin.VM.HostID == start.Power.HostID &&
		vmhost.ValidateManagedCommand(pin) == nil
}

// clusterFitCPU is a fixed CPU definition with every feature the cluster's hosts do not all
// provide turned off, and any Core turned off before turned back on once they all do; it never
// requires a feature outside the VM's own. changed is false when there is nothing to change, and
// always while the baseline leaves out a host that did not answer or the VM keeps its CPU.
func clusterFitCPU(cpu protocol.VMCPU, baseline protocol.CPUBaseline) (fitted protocol.VMCPU, changed bool) {
	if cpu.Keep || len(cpu.Features) == 0 || baseline.Error != "" || len(baseline.ExcludedMembers) != 0 || len(baseline.Features) == 0 {
		return cpu, false
	}
	own := cpu.Limit
	if len(own) == 0 {
		own = cpu.Features
	}
	provided := map[string]bool{}
	for _, f := range baseline.Features {
		provided[f.Name] = provided[f.Name] || f.Policy == "require"
	}
	features := slices.Clone(own)
	for i, f := range features {
		if f.Policy == "require" && !provided[f.Name] {
			features[i].Policy = "disable"
		}
	}
	if slices.Equal(features, cpu.Features) {
		return cpu, false
	}
	cpu.Features, cpu.Limit = features, nil
	if !slices.Equal(features, own) {
		cpu.Limit = own
	}
	return cpu, true
}

// clusterCPUUnfitted names the running VMs whose CPU requires a feature some host of the cluster
// lacks: they move only to hosts that have it, until a power off and on fits them.
func clusterCPUUnfitted(specs []protocol.VMCreateSpec, vms []protocol.VM, baseline protocol.CPUBaseline) []string {
	running := map[string]bool{}
	for _, vm := range vms {
		running[vm.ID] = vm.State == "running"
	}
	var names []string
	for _, v := range specs {
		nestedOff := v.CPU.Nested != nil && !*v.CPU.Nested
		if fitted, changed := clusterFitCPU(v.CPU, baseline); running[v.ID] && changed && slices.ContainsFunc(v.CPU.Features, func(f protocol.CPUFeature) bool {
			return f.Policy == "require" && !(nestedOff && vmhost.IsNestingCPUFeature(f.Name)) && !slices.Contains(fitted.Features, f)
		}) {
			names = append(names, v.Name)
		}
	}
	slices.Sort(names)
	return names
}

// ClusterVMCPUCheck is the cluster-vm-cpu convergence check: degraded while a VM running on this
// host requires a CPU feature another host lacks.
func ClusterVMCPUCheck(s *Store, specs []protocol.VMCreateSpec, vms []protocol.VM) protocol.Check {
	check := protocol.Check{Name: "cluster-vm-cpu", Status: "healthy", ObservedAt: time.Now().UTC()}
	baseline, ok := lastClusterCPUBaseline(s)
	if !ok || baseline.Error != "" {
		check.Status, check.Error = "unknown", "Nex has not checked every host's CPU yet."
		return check
	}
	names := clusterCPUUnfitted(specs, vms, baseline)
	if len(names) == 1 {
		check.Status, check.Error = "degraded", names[0]+" uses a CPU other hosts don't support. Shut it down and start it again to fix."
	} else if len(names) > 1 {
		check.Status, check.Error = "degraded", strings.Join(names, ", ")+" use CPUs other hosts don't support. Shut them down and start them again to fix."
	}
	return check
}

func latestClusterCPUVendorPin(ctx context.Context, engine *vmhost.ManagedEngine, start protocol.Command) (protocol.Command, bool) {
	pin, err := engine.CurrentVMDefinitionCommand(ctx, start.Power.VMID)
	return pin, err == nil && isClusterCPUVendorPinID(pin.OperationID) && clusterCPUVendorPinMatchesStart(pin, start)
}

// confirmClusterCPUVendorPin keeps a shared VM's start paths, not just the original parent,
// behind the applied pin's receipt. An already confirmed pin needs no peer or LUN
// round trip, preserving the ordinary outage and lease-covered start behavior. A local VM's
// pin is confirmed by its own host as it applies it; one whose local admission declined (as for
// any edit: no verified records yet, or a private network) takes the master's path and this check.
func confirmClusterCPUVendorPin(ctx context.Context, s *Store, spec protocol.VMCreateSpec) error {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	pin, err := engine.CurrentVMDefinitionCommand(ctx, spec.ID)
	if err != nil || !isClusterCPUVendorPinID(pin.OperationID) {
		return err
	}
	if pin.Kind != "vm-update" || pin.VM == nil || !reflect.DeepEqual(*pin.VM, spec) {
		return errors.New("automatic CPU pin does not match the current VM definition")
	}
	confirmed, err := engine.VMUpdateClusterConfirmed(pin)
	if err != nil || confirmed {
		return err
	}
	evidence, err := engine.SuccessfulVMUpdateEvidence(ctx, spec.ID)
	if err != nil || evidence.OperationID != pin.OperationID || !reflect.DeepEqual(evidence.Current, spec) {
		return errors.New("automatic CPU pin lacks exact succeeded update evidence")
	}
	if err := PublishClusterVMInventory(ctx, s); err != nil {
		return err
	}
	if err := clusterVMRequestPeer(ctx, s, spec.ID, "define", nil, false, &spec, nil); err != nil {
		return err
	}
	if err := confirmClusterVMCreation(ctx, s, spec); err != nil {
		return err
	}
	return engine.ConfirmVMUpdateCluster(ctx, pin)
}

func clusterMemberName(m protocol.ClusterMember) string {
	if m.Hostname != "" {
		return m.Hostname
	}
	return m.HostID
}

// memberHostName is the cluster's name for host hostID, or the ID when membership does not name it.
func memberHostName(s *Store, hostID string) string {
	if membership, err := Membership(s); err == nil {
		if member, ok := clusterMemberByID(membership, hostID); ok {
			return clusterMemberName(member)
		}
	}
	return hostID
}

func clusterCPUBaseline(ctx context.Context, s *Store, machine string) (protocol.CPUBaseline, error) {
	membership, err := Membership(s)
	if err != nil {
		return protocol.CPUBaseline{}, err
	}
	if membership.MasterHostID != s.State.HostID {
		return protocol.CPUBaseline{}, errors.New("CPU baseline belongs to the cluster master")
	}
	if !clusterCPUMachine(machine) || len(membership.Members) > 64 {
		return protocol.CPUBaseline{}, errors.New("unsupported CPU baseline request")
	}
	var cpus []string
	var members []protocol.ClusterMember
	var excluded []string
	vendors := map[string]bool{}
	for _, member := range membership.Members {
		if member.Status == "ejected" {
			continue
		}
		// A member that is not ready, or that does not answer at all, is left out and named, so one
		// powered-off host does not leave the whole cluster without a CPU baseline. A member that
		// answers must report a usable CPU: an error or bad data fails discovery rather than
		// loosen the baseline.
		if member.Status != "ready" {
			excluded = append(excluded, clusterMemberName(member))
			continue
		}
		observation, err := clusterMemberCPU(ctx, s, membership, member, machine)
		if errors.Is(err, errClusterCPUPeerUnreachable) {
			excluded = append(excluded, clusterMemberName(member))
			continue
		}
		if err != nil {
			return protocol.CPUBaseline{}, err
		}
		vendor, err := clusterCPUVendor(observation.CPU)
		if err != nil {
			return protocol.CPUBaseline{}, err
		}
		vendors[vendor] = true
		cpus = append(cpus, observation.CPU)
		members = append(members, member)
	}
	native := clusterNativeBaseline
	if len(vendors) > 1 {
		native = clusterNativeCrossVendorBaseline
	}
	baseline, err := native(ctx, cpus, machine)
	if err != nil {
		return protocol.CPUBaseline{}, err
	}
	if !validClusterCPUDefinition(baseline) {
		return protocol.CPUBaseline{}, errors.New("native CPU baseline is invalid")
	}
	for _, member := range members {
		if member.HostID == s.State.HostID {
			err = clusterNativeCompare(ctx, baseline.Model, baseline.Features, machine)
		} else {
			request := clusterCPUComparison{Generation: membership.Generation, Machine: machine, Model: baseline.Model, Features: baseline.Features}
			var confirmed clusterCPUComparison
			err = clusterCPURequest(ctx, s, member.PeerOrigin, member.HostID, http.MethodPost, "compare", request, &confirmed)
			if err == nil && !reflect.DeepEqual(request, confirmed) {
				err = errors.New("member did not confirm the exact CPU definition")
			}
		}
		if err != nil {
			return protocol.CPUBaseline{}, err
		}
	}
	current, err := Membership(s)
	if err != nil || !reflect.DeepEqual(current, membership) {
		return protocol.CPUBaseline{}, errors.New("cluster membership changed during CPU discovery")
	}
	baseline.Machine, baseline.Generation, baseline.MemberCount, baseline.ObservedAt, baseline.ExcludedMembers = machine, membership.Generation, len(members), time.Now().UTC(), excluded
	return baseline, nil
}

func compareClusterCPU(ctx context.Context, s *Store, membership protocol.ClusterMembership, request clusterCPUComparison) error {
	if request.Generation != membership.Generation || !clusterCPUMachine(request.Machine) || !protocol.ValidCPUModel(request.Model) || protocol.ValidateCPUFeatures(request.Model, request.Features) != nil {
		return errors.New("invalid or stale CPU comparison")
	}
	if membership.MasterHostID != s.State.HostID {
		endpoint, err := ClusterMasterURL(s)
		if err != nil {
			return err
		}
		var confirmed clusterCPUComparison
		if err := clusterCPURequest(ctx, s, endpoint, "", http.MethodPost, "cluster-compare", request, &confirmed); err != nil {
			return err
		}
		if !reflect.DeepEqual(request, confirmed) {
			return errors.New("master did not confirm the exact CPU definition")
		}
		return nil
	}
	if len(membership.Members) > 64 {
		return errors.New("unsupported CPU comparison request")
	}
	for _, member := range membership.Members {
		if member.Status == "ejected" {
			continue
		}
		if member.Status != "ready" {
			return errors.New("every cluster member must be ready for CPU resolution")
		}
		var err error
		if member.HostID == s.State.HostID {
			err = clusterNativeCompare(ctx, request.Model, request.Features, request.Machine)
		} else {
			var confirmed clusterCPUComparison
			err = clusterCPURequest(ctx, s, member.PeerOrigin, member.HostID, http.MethodPost, "compare", request, &confirmed)
			if err == nil && !reflect.DeepEqual(request, confirmed) {
				err = errors.New("member did not confirm the exact CPU definition")
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// ClusterCPUHandler is a read-only authenticated Core peer API. Only the master may
// inspect a member's CPU; admitted peers may request a baseline or cluster-wide comparison.
func ClusterCPUHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		operation := strings.TrimPrefix(r.URL.Path, clusterCPUPath)
		var err error
		if operation == "baseline" || operation == "cluster-compare" {
			_, err = AuthenticateClusterPeer(s, r)
		} else {
			_, err = AuthenticateClusterMaster(s, r)
		}
		if err != nil {
			http.Error(w, "CPU peer rejected", http.StatusUnauthorized)
			return
		}
		membership, err := Membership(s)
		if err != nil {
			http.Error(w, "membership unavailable", http.StatusConflict)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		var result any
		switch operation {
		case "capabilities", "baseline":
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			machine := r.URL.Query().Get("machine")
			generation, e := strconv.ParseUint(r.URL.Query().Get("generation"), 10, 64)
			if e != nil || !clusterCPUMachine(machine) {
				http.Error(w, "invalid CPU request", http.StatusBadRequest)
				return
			}
			if generation != membership.Generation {
				http.Error(w, "membership generation changed", http.StatusConflict)
				return
			}
			if operation == "baseline" {
				result, err = cachedClusterCPUBaseline(ctx, s, machine)
			} else {
				var cpu string
				cpu, err = clusterHostCPU(ctx, machine)
				result = clusterCPUObservation{Generation: generation, Machine: machine, CPU: cpu}
			}
		case "compare", "cluster-compare":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var request clusterCPUComparison
			decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, clusterCPULimit))
			if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF || !clusterCPUMachine(request.Machine) || !protocol.ValidCPUModel(request.Model) || protocol.ValidateCPUFeatures(request.Model, request.Features) != nil {
				http.Error(w, "invalid CPU comparison", http.StatusBadRequest)
				return
			}
			if request.Generation != membership.Generation {
				http.Error(w, "membership generation changed", http.StatusConflict)
				return
			}
			if operation == "cluster-compare" {
				err = compareClusterCPU(ctx, s, membership, request)
			} else {
				err = clusterNativeCompare(ctx, request.Model, request.Features, request.Machine)
			}
			result = request
		default:
			http.NotFound(w, r)
			return
		}
		current, currentErr := Membership(s)
		if err == nil && (currentErr != nil || !reflect.DeepEqual(current, membership)) {
			err = errors.New("cluster membership changed during CPU discovery")
		}
		if err != nil {
			http.Error(w, "CPU compatibility could not be verified", http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	})
}

// resolveAutomaticVMCPU freezes the cluster-compatible generic CPU before ownership admission.
// The original Controller command stays in the agent journal for exact replay.
func resolveAutomaticVMCPU(ctx context.Context, s *Store, cmd protocol.Command) (protocol.Command, error) {
	if cmd.VM == nil || (cmd.Kind != "vm-create" && cmd.Kind != "vm-update") {
		return cmd, nil
	}
	entry, ok := s.State.Journal[cmd.OperationID]
	if !ok || entry.Command == nil || !reflect.DeepEqual(*entry.Command, cmd) {
		return cmd, errors.New("CPU resolution requires the original journaled command")
	}
	if entry.ResolvedCPU != nil {
		vm := *cmd.VM
		vm.CPU = *entry.ResolvedCPU
		cmd.VM = &vm
		return cmd, nil
	}
	if !entry.ResolveCPU {
		return cmd, nil
	}
	if _, exists := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).JournaledCommand(cmd.OperationID); exists {
		return cmd, nil
	}
	if len(cmd.VM.CPU.Features) != 0 || !generic64CPU(cmd.VM.CPU.Model) {
		return cmd, nil
	}
	if cmd.Kind == "vm-update" {
		previous, err := clusterVMUpdatePrevious(ctx, s, cmd.VM.ID)
		if err != nil {
			return cmd, err
		}
		if previous.CPU.Model == cmd.VM.CPU.Model {
			if len(previous.CPU.Features) == 0 {
				return cmd, nil
			}
			cpu := cmd.VM.CPU
			cpu.Features = append([]protocol.CPUFeature(nil), previous.CPU.Features...)
			cpu.Limit = slices.Clone(previous.CPU.Limit)
			if cpu.VendorID == "" {
				cpu.VendorID = previous.CPU.VendorID
			}
			vm := *cmd.VM
			vm.CPU = cpu
			cmd.VM = &vm
			return cmd, nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	machine := cmd.VM.Boot.Machine
	if machine == "" {
		machine = "q35"
	}
	membership, err := Membership(s)
	if err != nil {
		return cmd, err
	}
	hostCPU, err := clusterHostCPU(ctx, machine)
	if err != nil {
		return cmd, fmt.Errorf("cannot observe host CPU features: %w", err)
	}
	baseline, err := clusterNativeBaseline(ctx, []string{hostCPU}, machine)
	if err != nil {
		return cmd, fmt.Errorf("cannot resolve host CPU features: %w", err)
	}
	baseline.Machine = machine
	if observed, ok := lastClusterCPUBaseline(s); ok {
		baseline.VendorID = observed.VendorID
	}
	resolved, err := clusterExpandedGuestCPU(ctx, cmd.VM.CPU.Model, baseline)
	if err != nil {
		return cmd, err
	}
	if err := clusterNativeCompare(ctx, resolved.Model, resolved.Features, machine); err != nil {
		return cmd, fmt.Errorf("host CPU comparison failed: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return cmd, err
	}
	current, err := Membership(s)
	if err != nil || !reflect.DeepEqual(current, membership) {
		return cmd, errors.New("cluster membership changed during CPU resolution")
	}
	cpu := cmd.VM.CPU
	cpu.Features = resolved.Features
	if resolved.VendorID != "" {
		cpu.VendorID = resolved.VendorID
	}
	vm := *cmd.VM
	vm.CPU = cpu
	cmd.VM = &vm
	return cmd, nil
}

func generic64CPU(model string) bool {
	for _, prefix := range []string{"qemu64", "kvm64"} {
		if model == prefix {
			return true
		}
		version, ok := strings.CutPrefix(model, prefix+"-v")
		if !ok || version == "" || version[0] < '1' || version[0] > '9' {
			continue
		}
		valid := true
		for _, c := range version[1:] {
			if c < '0' || c > '9' {
				valid = false
			}
		}
		if valid {
			return true
		}
	}
	return false
}
