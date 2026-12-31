// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func mapNetwork(op string, n protocol.NetworkRegistration, generation uint64, host, uplink, method string) protocol.Command {
	return protocol.Command{OperationID: op, Kind: "network-map", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "network", Action: "map", ResourceID: n.ID, ClusterID: n.ClusterID, HostID: n.HostID, ExpectedGeneration: generation,
		HostUplink: &protocol.HostUplink{HostID: host, Uplink: uplink, Method: method},
	}}
}

// The cluster master records each member's uplink as a row on its own registration, one generation
// per change; detection never replaces a row and the master's own uplink never moves.
func TestNetworkMapFoldsHostUplinkRows(t *testing.T) {
	e, n := removalEngine(t)
	succeed(t, e, mapNetwork("map-1", n, 1, "member-1", "nex0", "detected"))
	applied := appliedNetworks(t, e)
	want := []protocol.HostUplink{{HostID: "member-1", Uplink: "nex0", Method: "detected"}}
	if len(applied) != 1 || applied[0].Generation != 2 || !reflect.DeepEqual(applied[0].HostUplinks, want) || applied[0].Uplink != n.Uplink || applied[0].Source != n.Source {
		t.Fatalf("network after detected map: %+v", applied)
	}
	state, _ := e.Applied(context.Background())
	if len(state.Networks) != 1 || !reflect.DeepEqual(state.Networks[0].HostUplinks, want) {
		t.Fatalf("inventory does not carry the rows a fresh Controller adopts: %+v", state.Networks)
	}

	refuse(t, e, mapNetwork("map-again", n, 2, "member-1", "nex1", "detected"), "host member-1 already has an uplink for this network; clear it to detect again")
	refuse(t, e, mapNetwork("map-stale", n, 1, "member-1", "nex1", "manual"), "the network changed since it was loaded")
	refuse(t, e, mapNetwork("map-master", n, 2, n.HostID, "nex1", "manual"), "the cluster master's uplink is the network's own; remove and re-add the network to change it")

	succeed(t, e, mapNetwork("map-manual", n, 2, "member-1", "nex1", "manual"))
	succeed(t, e, mapNetwork("map-other", n, 3, "member-2", "bond0", "detected"))
	want = []protocol.HostUplink{{HostID: "member-1", Uplink: "nex1", Method: "manual"}, {HostID: "member-2", Uplink: "bond0", Method: "detected"}}
	if applied = appliedNetworks(t, e); applied[0].Generation != 4 || !reflect.DeepEqual(applied[0].HostUplinks, want) {
		t.Fatalf("network after a manual change and a second host: %+v", applied)
	}
	succeed(t, e, mapNetwork("clear-1", n, 4, "member-1", "", ""))
	succeed(t, e, mapNetwork("clear-2", n, 5, "member-2", "", ""))
	if applied = appliedNetworks(t, e); applied[0].Generation != 6 || applied[0].HostUplinks != nil {
		t.Fatalf("network after clearing every row: %+v", applied)
	}
	// A rename keeps the rows.
	succeed(t, e, mapNetwork("map-3", n, 6, "member-1", "nex0", "detected"))
	succeed(t, e, renameNetwork("rename", n, 7, "Production"))
	if applied = appliedNetworks(t, e); applied[0].Generation != 8 || applied[0].Name != "Production" || len(applied[0].HostUplinks) != 1 {
		t.Fatalf("network after rename: %+v", applied)
	}

	// A registration carries only the operator's manual choice, one per other host.
	withRows := n
	withRows.ID, withRows.HostUplinks = "net-2", []protocol.HostUplink{{HostID: "member-1", Uplink: "nex0", Method: "manual"}}
	if err := validateManaged(protocol.Command{OperationID: "op", Kind: "network-register", Network: &withRows}); err != nil {
		t.Fatalf("a registration with a manual member uplink was refused: %v", err)
	}
	for name, rows := range map[string][]protocol.HostUplink{
		"detected":  {{HostID: "member-1", Uplink: "nex0", Method: "detected"}},
		"master":    {{HostID: n.HostID, Uplink: "nex0", Method: "manual"}},
		"duplicate": {{HostID: "member-1", Uplink: "nex0", Method: "manual"}, {HostID: "member-1", Uplink: "nex1", Method: "manual"}},
		"empty":     {{HostID: "member-1", Method: "manual"}},
	} {
		bad := withRows
		bad.HostUplinks = rows
		if validateManaged(protocol.Command{OperationID: "op", Kind: "network-register", Network: &bad}) == nil {
			t.Fatalf("a registration with %s host uplinks was accepted", name)
		}
	}
}

// A member moves its own copy of a cluster VLAN only through its private path, and never while a
// local VM uses the network.
func TestLocalUplinkRemapRefusedWhileAVMUsesTheNetwork(t *testing.T) {
	e, n := removalEngine(t)
	v := protocol.VMCreateSpec{
		ID: "12345678-1234-4234-8234-123456789012", ClusterID: "cluster", HostID: "host", Name: "guest",
		CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512},
		Disks: []protocol.VMDisk{{StorageID: "st-1", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 1}},
		NICs:  []protocol.VMNIC{{NetworkID: n.ID, Model: "virtio"}}, Boot: protocol.VMBoot{Firmware: "bios"},
	}
	if err := e.save(managedJournal{
		Command: protocol.Command{OperationID: "op-vm", Kind: "vm-create", VM: &v},
		Result:  protocol.Result{OperationID: "op-vm", Status: "succeeded"},
	}); err != nil {
		t.Fatal(err)
	}
	want := "network is used by VM " + v.ID + "; move or detach it before changing this host's uplink"
	if err := e.CheckLocalUplinkRemap(n.ID, "nexr"); err == nil || err.Error() != want {
		t.Fatalf("remap precheck = %v", err)
	}
	r, err := e.ExecuteLocalUplinkRemap(context.Background(), mapNetwork("remap", n, 1, n.HostID, "nexr", "manual"))
	if err != nil || r.Status == "succeeded" || r.Error != want {
		t.Fatalf("remap with a local VM = %+v, %v", r, err)
	}
	if applied := appliedNetworks(t, e); applied[0].Uplink != n.Uplink || applied[0].Generation != 0 {
		t.Fatalf("a refused remap moved the network: %+v", applied)
	}
}

// TestLocalUplinkRemapNetns moves a member's guest bridge between real links. Run it inside a
// disposable network namespace with sysfs remounted, as TestGuestVLANNetns describes.
func TestLocalUplinkRemapNetns(t *testing.T) {
	if os.Getenv("NEX_NETNS_TEST") == "" {
		t.Skip("set NEX_NETNS_TEST=1 inside a disposable network namespace")
	}
	ctx := context.Background()
	for _, args := range [][]string{{"link", "add", "r0", "type", "dummy"}, {"link", "add", "r1", "type", "dummy"}} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "interfaces"), []byte("auto lo\niface lo inet loopback\n"), 0644)
	e := &ManagedEngine{stateDir: filepath.Join(dir, "state"), networkDir: dir}
	n := vlanNet("r0", 100)
	if r, err := e.Execute(ctx, protocol.Command{OperationID: "op-vlan", Kind: "network-register", Network: &n}, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("register: %v %+v", err, r)
	}
	remap := mapNetwork("remap", n, 1, n.HostID, "r1", "manual")
	if r, err := e.Execute(ctx, remap, nil); err != nil || r.Status == "succeeded" || !strings.Contains(r.Error, "the cluster master's uplink is the network's own") {
		t.Fatalf("wire remap of this host's own uplink = %+v, %v", r, err)
	}
	remap.OperationID = "remap-local"
	if r, err := e.ExecuteLocalUplinkRemap(ctx, remap); err != nil || r.Status != "succeeded" {
		t.Fatalf("local remap: %v %+v", err, r)
	}
	if exists("/sys/class/net/r0v100") || exists("/sys/class/net/r0.100") || exists(filepath.Join(dir, "interfaces.d", "nex-r0v100")) {
		t.Fatal("the old bridge survived the remap")
	}
	if !exists("/sys/class/net/r1v100/brif/r1.100") || !exists(filepath.Join(dir, "interfaces.d", "nex-r1v100")) {
		t.Fatal("the new bridge was not built")
	}
	applied, err := e.AppliedNetworks()
	if err != nil || len(applied) != 1 || applied[0].Uplink != "r1" || applied[0].Source != "r1v100" || applied[0].Generation != 2 || applied[0].HostUplinks != nil {
		t.Fatalf("network after remap: %+v %v", applied, err)
	}
	if err := e.EnsureAppliedNetwork(ctx, n.ID); err != nil {
		t.Fatal("remapped bridge does not verify:", err)
	}
}

func TestHostUplinkRetirementTakesJournalLockBeforeClusterAdmission(t *testing.T) {
	e, n := removalEngine(t)
	succeed(t, e, mapNetwork("map-retire", n, 1, "member-1", "nex0", "manual"))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if lock != nil {
			unlock(lock)
		}
	}()
	admitted := make(chan struct{})
	released := make(chan error, 1)
	done := make(chan error, 1)
	command := mapNetwork("retire", n, 2, "member-1", "", "")
	go func() {
		result, err := e.ExecuteHostUplinkRetirement(ctx, command, func() (func(), error) {
			close(admitted)
			return func() {
				journal, readErr := e.readJournal(command.OperationID + ".json")
				if readErr == nil && journal.Result.Status != "succeeded" {
					readErr = errors.New("cluster admission released before successful journal persistence")
				}
				released <- readErr
			}, nil
		})
		if err == nil && result.Status != "succeeded" {
			err = errors.New(result.Error)
		}
		done <- err
	}()
	select {
	case <-admitted:
		t.Fatal("retirement acquired cluster admission while waiting for operations.lock")
	case <-time.After(100 * time.Millisecond):
	}
	unlock(lock)
	lock = nil
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("retirement did not resume after native journal recovery released its lock")
	}
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	if got := appliedNetworks(t, e); len(got) != 1 || got[0].Generation != 3 || len(got[0].HostUplinks) != 0 {
		t.Fatalf("retirement after journal recovery = %+v", got)
	}
}

func TestHostUplinkRetirementRevalidatesAdmissionWithoutPoisoningRetry(t *testing.T) {
	e, n := removalEngine(t)
	succeed(t, e, mapNetwork("map-retire", n, 1, "member-1", "nex0", "manual"))
	cmd := mapNetwork("retire", n, 2, "member-1", "", "")
	result, err := e.ExecuteHostUplinkRetirement(context.Background(), cmd, func() (func(), error) {
		return nil, ErrHostUplinkRetirementDeferred
	})
	if !errors.Is(err, ErrHostUplinkRetirementDeferred) || result.Status == "succeeded" {
		t.Fatalf("changed membership admitted retirement: %+v, %v", result, err)
	}
	if _, err := os.Stat(filepath.Join(e.stateDir, cmd.OperationID+".json")); !os.IsNotExist(err) {
		t.Fatalf("deferred admission persisted a failed stable receipt: %v", err)
	}
	result, err = e.ExecuteHostUplinkRetirement(context.Background(), cmd, func() (func(), error) {
		return func() {}, nil
	})
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("unchanged generation could not retry after admission recovered: %+v, %v", result, err)
	}
}

func TestHostUplinkRetirementRecoveryPreservesOtherPendingMaps(t *testing.T) {
	for _, name := range []string{"operator-clear", "same-id-remap"} {
		t.Run(name, func(t *testing.T) {
			e, n := removalEngine(t)
			succeed(t, e, mapNetwork("initial-map", n, 1, "member-1", "nex0", "manual"))
			command := HostUplinkRetirementCommand(n, "member-1", 2)
			if name == "operator-clear" {
				command.OperationID = "operator-clear"
			} else {
				command.ResourceLifecycle.HostUplink.Uplink = "nex1"
				command.ResourceLifecycle.HostUplink.Method = "manual"
			}
			if err := e.save(managedJournal{Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "pending"}, Stage: "validating"}); err != nil {
				t.Fatal(err)
			}
			if err := e.ReconcileHostUplinkRetirements(context.Background(), func(*protocol.ResourceLifecycleRequest) (func(), bool, error) {
				return nil, true, nil
			}); err != nil {
				t.Fatal(err)
			}
			next := mapNetwork("next-map", n, 2, "member-1", "nex2", "manual")
			result, err := e.Execute(context.Background(), next, nil)
			if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "lifecycle operation is unresolved") {
				t.Fatalf("retirement recovery bypassed another pending map: %+v, %v", result, err)
			}
			succeed(t, e, command)
			next.OperationID = "after-map-recovery"
			next.ResourceLifecycle.ExpectedGeneration = 3
			succeed(t, e, next)
			networks := appliedNetworks(t, e)
			want := []protocol.HostUplink{{HostID: "member-1", Uplink: "nex2", Method: "manual"}}
			if len(networks) != 1 || networks[0].Generation != 4 || !reflect.DeepEqual(networks[0].HostUplinks, want) {
				t.Fatalf("ordinary map recovery did not remain available: %+v", networks)
			}
		})
	}
}
