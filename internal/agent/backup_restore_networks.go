// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func restoreUsesNetwork(run protocol.BackupRun, networkID string) bool {
	if !restoreBackupCommand(run.Kind) || backupRunSettled(run.Status) || len(run.AdmittedSpec) == 0 {
		return false
	}
	var spec protocol.VMCreateSpec
	return json.Unmarshal(run.AdmittedSpec, &spec) == nil && clusterVMUsesResource(spec, "network", networkID)
}

func restoringHosts(s *Store, membership protocol.ClusterMembership, networkID string) (map[string]bool, error) {
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		return nil, errors.New("cannot check which networks restores are using")
	}
	hosts := map[string]bool{}
	for _, run := range runs {
		if restoreHostCurrent(membership, run.HostID) && restoreUsesNetwork(run, networkID) {
			hosts[run.HostID] = true
		}
	}
	return hosts, nil
}

func restoreNetworkTarget(old protocol.BackupNetworkReference, choice protocol.RestoreNetworkMapping, targets []protocol.NetworkRegistration) (protocol.NetworkRegistration, string) {
	var named, exact []protocol.NetworkRegistration
	for _, n := range targets {
		if n.ID == old.ID {
			return n, "same"
		}
		if old.Name != "" && n.Name == old.Name {
			named = append(named, n)
			if n.Kind == old.Kind && n.VLAN == old.VLAN {
				exact = append(exact, n)
			}
		}
	}
	if choice.Skip {
		return protocol.NetworkRegistration{}, "skipped"
	}
	if choice.NetworkID != "" {
		for _, n := range targets {
			if n.ID == choice.NetworkID {
				return n, "mapped"
			}
		}
		// Don't silently change the operator's selection if the target disappeared.
		return protocol.NetworkRegistration{}, "unavailable"
	}
	if len(named) == 1 {
		return named[0], "name"
	}
	if len(exact) == 1 {
		return exact[0], "name"
	}
	return protocol.NetworkRegistration{}, "unmatched"
}

var restorePrivateAccess = privateNetworkExecutionContext
var restoreNativeNetwork = vmhost.CheckRestoreNetwork

func restoreNetworks(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, captured protocol.VMCreateSpec, refs *protocol.BackupReferences, mapping protocol.RestoreNetworkMap, current ...protocol.VMNIC) ([]protocol.VMNIC, []protocol.RestoreAdapter, []protocol.BackupAdvisory, error) {
	return resolveRestoreNetworks(ctx, s, engine, captured, refs, mapping, true, current, "")
}

// current are adapters the restored VM already has on this host. A shared network that lost its
// connection keeps those, as it keeps a running VM's.
func resolveRestoreNetworks(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, captured protocol.VMCreateSpec, refs *protocol.BackupReferences, mapping protocol.RestoreNetworkMap, checkPrivate bool, current []protocol.VMNIC, restoreID string) ([]protocol.VMNIC, []protocol.RestoreAdapter, []protocol.BackupAdvisory, error) {
	var nics []protocol.VMNIC
	var adapters []protocol.RestoreAdapter
	var notes []protocol.BackupAdvisory
	if refs == nil {
		notes = append(notes, protocol.BackupAdvisory{Code: "references_missing", Message: "This backup has no resource names. Check the network and device choices."})
		refs = &protocol.BackupReferences{}
	}
	for id := range mapping {
		if !slices.ContainsFunc(captured.NICs, func(n protocol.VMNIC) bool { return n.NetworkID == id }) {
			return nil, nil, nil, fmt.Errorf("%w: the selected network is not in this backup", ErrBackupInvalid)
		}
	}
	if len(captured.NICs) == 0 {
		return nil, nil, notes, nil
	}
	targets, err := engine.AppliedNetworks()
	if err != nil {
		return nil, nil, nil, err
	}
	targets = slices.DeleteFunc(targets, func(n protocol.NetworkRegistration) bool {
		return n.Tombstone || n.HostID != s.State.HostID || n.ClusterID != s.State.ClusterID || n.Kind == "shared" && n.Source == ""
	})
	counts := make(map[string]int)
	for _, n := range targets {
		counts[n.Name]++
	}
	var choices []protocol.RecoveryChoice
	for _, n := range targets {
		label := n.Name
		if counts[n.Name] > 1 {
			kind := n.Kind
			if n.VLAN != 0 {
				kind = fmt.Sprintf("VLAN %d", n.VLAN)
			}
			label += " (" + kind + ", " + n.ID + ")"
		}
		choices = append(choices, protocol.RecoveryChoice{ID: n.ID, Name: label})
	}
	published := false
	ready, failed := map[string]bool{}, map[string]string{}
	for i, nic := range captured.NICs {
		old := protocol.BackupNetworkReference{ID: nic.NetworkID}
		for _, ref := range refs.Networks {
			if ref.ID == old.ID {
				old = ref
				break
			}
		}
		nic.MAC = protocol.NICMAC(captured.ID, i, nic)
		label := cmp.Or(old.Name, old.ID)
		if old.VLAN != 0 {
			label += fmt.Sprintf(" (VLAN %d)", old.VLAN)
		}
		target, match := restoreNetworkTarget(old, mapping[old.ID], targets)
		adapter := protocol.RestoreAdapter{Recorded: nic, Network: protocol.RecoveryNetworkChoice{ID: old.ID, Name: label}}
		if target.ID != "" {
			if _, checked := ready[target.ID]; !checked {
				var err error
				if target.Kind != "private" {
					err = restoreNativeNetwork(ctx, target)
					if err == nil && target.Kind == "shared" && !slices.ContainsFunc(current, func(nic protocol.VMNIC) bool { return nic.NetworkID == target.ID }) {
						err = localSharedNetworkFailure(s, target)
						if err == nil && restoreID != "" {
							err = confirmRestoreBridge(ctx, s, target, restoreID, &published)
						}
						if err != nil {
							failed[target.ID] = err.Error()
						}
					}
				} else if checkPrivate {
					probe := nic
					probe.NetworkID = target.ID
					_, err = restorePrivateAccess(ctx, s, protocol.VMCreateSpec{NICs: []protocol.VMNIC{probe}})
				}
				if ctx.Err() != nil {
					return nil, nil, nil, ctx.Err()
				}
				ready[target.ID] = err == nil
			}
			if !ready[target.ID] {
				match = "unavailable"
			}
		}
		adapter.Match = match
		adapter.TargetName = target.Name
		if target.ID != old.ID && match != "name" {
			adapter.Network.Choices = choices
		}
		if target.ID != "" && match != "unavailable" {
			adapter.Network.MappedTo = target.ID
			nic.NetworkID = target.ID
			nics = append(nics, nic)
		}
		adapters = append(adapters, adapter)
		note := protocol.BackupAdvisory{Code: "network_" + match, Subject: fmt.Sprintf("Adapter %d", i+1), Recorded: fmt.Sprintf("%s %s on %s", nic.Model, nic.MAC, label)}
		if nic.MTU != 0 {
			note.Recorded += fmt.Sprintf(", MTU %d", nic.MTU)
		}
		if nic.DisableRXChecksumOffload {
			note.Recorded += ", receive checksum offload off"
		}
		switch match {
		case "mapped":
			note.Message = "Connected to " + target.Name + " as selected."
		case "skipped":
			note.Message = "Left out as selected. Add the adapter later in VM settings."
		case "unavailable":
			note.Message = cmp.Or(failed[target.ID], "The network is unavailable.") + " Add the adapter when the network is ready."
		case "unmatched":
			note.Message = "No single network matches. Choose a network or add the adapter later."
		default:
			continue
		}
		notes = append(notes, note)
	}
	return nics, adapters, notes, nil
}

// An edit can finish before the master sees this member's restore. Check the bridge
// again after the master has recorded the run that reserves it.
func confirmRestoreBridge(ctx context.Context, s *Store, n protocol.NetworkRegistration, op string, published *bool) error {
	m, err := Membership(s)
	if err != nil {
		return err
	}
	if m.MasterHostID == s.State.HostID {
		if networkChangePending(s, n.ID) {
			return errors.New("the network is being changed")
		}
		// An earlier edit could have completed since we selected the adapter.
		latest, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
		if err != nil || !slices.ContainsFunc(latest, func(row protocol.NetworkRegistration) bool {
			return row.ID == n.ID && !row.Tombstone && row.Source == n.Source
		}) {
			return errors.New("the shared bridge has changed")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if !*published {
		*published = true
		// A previous inventory may already have delivered the reservation.
		_ = publishClusterVMInventory(ctx, s, false, "")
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
	held, err := fetchClusterNetwork(ctx, s, c, master, n.ID, url.Values{"restore_operation_id": {op}})
	if err != nil || held.Kind != "shared" || held.Source != n.Source {
		return errors.New("the cluster master could not confirm the shared bridge")
	}
	return nil
}

// A long copy can outlive network proofs and the availability of hardware.
// Never change the plan once the host journals the definition.
func restoreDefinitionContext(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, run *protocol.BackupRun, out *vmhost.RestoreOutputs, current []protocol.VMNIC) (context.Context, error) {
	if _, started := engine.JournaledCommand(run.OperationID); started {
		return privateNetworkExecutionContext(ctx, s, out.Spec)
	}
	next := out.Spec
	notes, err := restoreSettings(engine, ctx, &next)
	if err != nil {
		return ctx, err
	}
	proved, networkNotes, err := restoredNetworkContext(ctx, s, engine, &next, current, run.OperationID)
	if err != nil {
		return ctx, err
	}
	if err := saveRestoreRecheck(s, run, next, append(notes, networkNotes...)); err != nil {
		return ctx, err
	}
	out.Spec = next
	return proved, nil
}

func recheckRestoreNetworks(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, run *protocol.BackupRun, spec *protocol.VMCreateSpec, current []protocol.VMNIC) (context.Context, error) {
	proved, notes, err := restoredNetworkContext(ctx, s, engine, spec, current, run.OperationID)
	if err != nil {
		return ctx, err
	}
	return proved, saveRestoreRecheck(s, run, *spec, notes)
}

func restoredNetworkContext(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, spec *protocol.VMCreateSpec, current []protocol.VMNIC, restoreID string) (context.Context, []protocol.BackupAdvisory, error) {
	if len(spec.NICs) == 0 {
		return ctx, nil, nil
	}
	proved, privateErr := restorePrivateAccess(ctx, s, *spec)
	nics, _, missing, err := resolveRestoreNetworks(ctx, s, engine, *spec, &protocol.BackupReferences{}, nil, privateErr != nil, current, restoreID)
	if err != nil {
		return ctx, nil, err
	}
	spec.NICs = nics
	if privateErr != nil {
		proved, err = restorePrivateAccess(ctx, s, *spec)
		if err != nil {
			return ctx, nil, err
		}
	}
	for i := range missing {
		missing[i].Code = "network_unavailable"
		missing[i].Message = "The network became unavailable during restore. Add the adapter when the network is ready."
	}
	return proved, missing, nil
}

func saveRestoreRecheck(s *Store, run *protocol.BackupRun, spec protocol.VMCreateSpec, notes []protocol.BackupAdvisory) error {
	if len(notes) == 0 {
		return nil
	}
	admitted, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	updated := *run
	for _, note := range notes {
		if !slices.Contains(updated.Advisories, note) {
			updated.Advisories = append(updated.Advisories, note)
		}
	}
	if len(updated.Advisories) == len(run.Advisories) && bytes.Equal(admitted, run.AdmittedSpec) {
		return nil
	}
	updated.AdmittedSpec = admitted
	if err := noteRestoreStage(s, &updated, run.Stage); err != nil {
		return err
	}
	*run = updated
	return nil
}
