// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterBondOutcomePath = "/api/v1/cluster/bonds/outcomes"
const clusterBondOutcomeLimit = 1 << 20

type clusterBondOutcomeReport struct {
	ClusterID            string                `json:"cluster_id"`
	HostID               string                `json:"host_id"`
	MembershipGeneration uint64                `json:"membership_generation"`
	Outcomes             []protocol.BondStatus `json:"outcomes"`
	Observations         []protocol.BondStatus `json:"observations,omitempty"`
}

type clusterBondOutcomeState struct {
	ClusterID       string                                   `json:"cluster_id"`
	Outcomes        map[string]protocol.BondStatus           `json:"outcomes"`
	Reservations    map[string]protocol.BondChildReservation `json:"reservations,omitempty"`
	EjectedBindings map[string]uint64                        `json:"ejected_bindings,omitempty"`
}

var clusterBondOutcomeMu sync.Mutex
var clusterBondObservations = map[string]map[string]protocol.BondStatus{}
var bondOutcomeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
var observeLocalManagedBond = func(ctx context.Context, engine *vmhost.ManagedEngine, id, host string) (protocol.BondStatus, error) {
	return engine.ObserveManagedBond(ctx, id, host)
}

func loadClusterBondOutcomes(s *Store) (clusterBondOutcomeState, error) {
	state := clusterBondOutcomeState{ClusterID: s.State.ClusterID, Outcomes: map[string]protocol.BondStatus{}, Reservations: map[string]protocol.BondChildReservation{}, EjectedBindings: map[string]uint64{}}
	b, err := os.ReadFile(filepath.Join(s.dir, "cluster/bond-outcomes.json"))
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil || len(b) > clusterBondOutcomeLimit {
		return state, errors.New("bond outcome authority is unavailable")
	}
	if json.Unmarshal(b, &state) != nil || state.ClusterID != s.State.ClusterID || state.Outcomes == nil {
		return state, errors.New("bond outcome authority is invalid")
	}
	if state.EjectedBindings == nil {
		state.EjectedBindings = map[string]uint64{}
	}
	if state.Reservations == nil {
		state.Reservations = map[string]protocol.BondChildReservation{}
	}
	return state, nil
}

func saveClusterBondOutcomes(s *Store, state clusterBondOutcomeState) error {
	b, err := json.Marshal(state)
	if err != nil || len(b) > clusterBondOutcomeLimit {
		return errors.New("bond outcome authority exceeds its limit")
	}
	return vmhost.AtomicWrite(filepath.Join(s.dir, "cluster/bond-outcomes.json"), b, 0600)
}

func validClusterBondOutcome(outcome protocol.BondStatus, registration protocol.BondRegistration, hostID string) bool {
	if outcome.HostID != hostID || outcome.BondID != registration.Bond.ID || !bondOutcomeID.MatchString(outcome.OperationID) || outcome.ObservedAt.IsZero() || len(outcome.Error) > 4096 {
		return false
	}
	device := ""
	for _, binding := range registration.Bond.Bindings {
		if binding.HostID == hostID {
			device = binding.Device
			break
		}
	}
	if device == "" || outcome.Device != device {
		return false
	}
	if outcome.Action == "create" || outcome.Action == "update" {
		if outcome.Generation != registration.Bond.Generation && !(registration.Tombstone && outcome.Generation+1 == registration.Bond.Generation) {
			return false
		}
	} else if outcome.Action == "remove" {
		if !registration.Tombstone || outcome.Generation != registration.Bond.Generation {
			return false
		}
	} else {
		return false
	}
	switch outcome.Status {
	case "pending", "needs_attention":
		return outcome.AppliedRevision == 0 && !outcome.Usable
	case "failed":
		return outcome.AppliedRevision == 0 && !outcome.Usable && (outcome.Effect == "not-applied" || outcome.Action == "update" && outcome.Effect == "rolled-back")
	case "succeeded":
		if outcome.Error != "" {
			return false
		}
		if outcome.Action == "remove" {
			return outcome.AppliedRevision == 0 && !outcome.Usable
		}
		return outcome.AppliedRevision == outcome.Generation && (outcome.Health == "healthy" && outcome.Usable || outcome.Health == "degraded" && outcome.Usable || outcome.Health == "unavailable" && !outcome.Usable)
	default:
		return false
	}
}

func bondReservationMatchesRetirement(request protocol.BondRequest, reservation protocol.BondChildReservation) bool {
	request.OperationID = reservation.OperationID
	want, err := bondChildReservation(request, reservation.MembershipGeneration)
	return err == nil && reflect.DeepEqual(want, reservation)
}

func validReservedBondOutcome(outcome protocol.BondStatus, registration protocol.BondRegistration, reservation protocol.BondChildReservation) bool {
	encoded, err := json.Marshal(outcome)
	if err != nil || len(encoded) > protocol.BondChildResultLimit {
		return false
	}
	if reservation.Valid() != nil || reservation.BondID != registration.Bond.ID || reservation.Generation > registration.Bond.Generation || outcome.ClusterID != "" && outcome.ClusterID != registration.Bond.ClusterID || outcome.HostID != reservation.HostID || outcome.BondID != reservation.BondID || outcome.OperationID != reservation.OperationID || outcome.Action != reservation.Action || outcome.Generation != reservation.Generation || outcome.Device != reservation.Binding.Device || outcome.ObservedAt.IsZero() || len(outcome.Error) > 4096 {
		return false
	}
	switch outcome.Status {
	case "pending", "needs_attention":
		return outcome.AppliedRevision == 0 && !outcome.Usable
	case "failed":
		return outcome.AppliedRevision == 0 && !outcome.Usable && (outcome.Effect == "not-applied" || outcome.Action == "update" && outcome.Effect == "rolled-back")
	case "succeeded":
		if outcome.Error != "" {
			return false
		}
		if outcome.Action == "remove" {
			return outcome.AppliedRevision == 0 && !outcome.Usable
		}
		return outcome.AppliedRevision == outcome.Generation && (outcome.Health == "healthy" && outcome.Usable || outcome.Health == "degraded" && outcome.Usable || outcome.Health == "unavailable" && !outcome.Usable)
	default:
		return false
	}
}

func validClusterBondObservation(observation protocol.BondStatus, registration protocol.BondRegistration, hostID string, outcomes map[string]protocol.BondStatus) bool {
	if registration.Tombstone || observation.Action != "create" && observation.Action != "update" || observation.Generation != registration.Bond.Generation || observation.ObservedAt.After(time.Now().UTC().Add(time.Minute)) {
		return false
	}
	receipt, ok := outcomes[hostID+":"+observation.OperationID]
	if !ok || receipt.Status != "succeeded" || receipt.Action != observation.Action || receipt.BondID != observation.BondID || receipt.Generation != observation.Generation {
		return false
	}
	if observation.Status == "succeeded" {
		return validClusterBondOutcome(observation, registration, hostID)
	}
	if observation.Status != "unknown" || observation.HostID != hostID || observation.BondID != registration.Bond.ID || observation.Device != receipt.Device || observation.ObservedAt.IsZero() || observation.Usable || observation.Health != "unknown" || observation.AppliedRevision != 0 || len(observation.Members) != 0 || len(observation.Error) > 4096 {
		return false
	}
	return true
}

// recordClusterBondOutcomes persists authenticated child outcomes before acknowledging them.
func recordClusterBondOutcomes(s *Store, report clusterBondOutcomeReport) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.Valid() != nil || peer.Membership.MasterHostID != s.State.HostID || report.ClusterID != peer.Membership.ClusterID || report.MembershipGeneration != peer.Membership.Generation || clusterAuthorityWritable(peer) != nil {
		return errors.New("current bond master authority is unavailable")
	}
	member, ok := clusterMemberByID(peer.Membership, report.HostID)
	if !ok || member.Status != "ready" || len(report.Outcomes) > 10000 || len(report.Observations) > 1024 {
		return errors.New("bond outcome host is not an eligible member")
	}
	bonds, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedBondsForCluster(s.State.ClusterID)
	if err != nil {
		return err
	}
	byID := map[string]protocol.BondRegistration{}
	for _, bond := range bonds {
		byID[bond.Bond.ID] = bond
	}
	clusterBondOutcomeMu.Lock()
	defer clusterBondOutcomeMu.Unlock()
	state, err := loadClusterBondOutcomes(s)
	if err != nil {
		return err
	}
	changed := false
	for _, outcome := range report.Outcomes {
		bond, ok := byID[outcome.BondID]
		key := outcome.HostID + ":" + outcome.OperationID
		reservation, reserved := state.Reservations[key]
		if !ok || !reserved || !validReservedBondOutcome(outcome, bond, reservation) || outcome.HostID != report.HostID {
			return errors.New("bond outcome has no matching child reservation")
		}
		if old, ok := state.Outcomes[key]; ok {
			if old.BondID != outcome.BondID || old.HostID != outcome.HostID || old.Action != outcome.Action || old.Generation != outcome.Generation || old.Device != outcome.Device {
				return errors.New("bond outcome operation identity changed")
			}
			if old.Status == "succeeded" || old.Status == "failed" {
				if !reflect.DeepEqual(old, outcome) {
					return errors.New("terminal bond outcome changed")
				}
				continue
			}
			if old.Status == "needs_attention" && outcome.Status == "pending" {
				continue
			}
		}
		if reservation.Status != "pending" || reservation.Generation != bond.Bond.Generation || reservation.MembershipGeneration != report.MembershipGeneration {
			return errors.New("bond child reservation is no longer current")
		}
		current := false
		for _, binding := range bond.Bond.Bindings {
			current = current || reflect.DeepEqual(binding, reservation.Binding)
		}
		if retirement, ok := retiringBondRequest(bond, reservation.HostID); ok {
			current = current || bondReservationMatchesRetirement(retirement, reservation)
		}
		if !current {
			return errors.New("bond child binding is no longer current")
		}
		if old, exists := state.Outcomes[key]; !exists || !reflect.DeepEqual(old, outcome) {
			state.Outcomes[key] = outcome
			changed = true
		}
		if (outcome.Status == "succeeded" || outcome.Status == "failed") && reservation.Status == "pending" {
			reservation.Status = "completed"
			state.Reservations[key] = reservation
			changed = true
		}
	}
	observations := map[string]protocol.BondStatus{}
	for _, observation := range report.Observations {
		bond, ok := byID[observation.BondID]
		key := observation.HostID + ":" + observation.BondID
		if !ok || observations[key].BondID != "" || !validClusterBondObservation(observation, bond, report.HostID, state.Outcomes) {
			return errors.New("bond observation does not match current desired authority")
		}
		observations[key] = observation
	}
	stored := clusterBondObservations[s.dir]
	additional := 0
	for key := range observations {
		if _, exists := stored[key]; !exists {
			additional++
		}
	}
	if len(stored)+additional > 4096 {
		return errors.New("bond observation capacity exceeded")
	}
	if changed {
		if err := saveClusterBondOutcomes(s, state); err != nil {
			return err
		}
	}
	if stored == nil {
		stored = map[string]protocol.BondStatus{}
		clusterBondObservations[s.dir] = stored
	}
	for key, observation := range observations {
		if previous, ok := stored[key]; !ok || observation.ObservedAt.After(previous.ObservedAt) {
			stored[key] = observation
		}
	}
	return nil
}

// ClusterBondOutcomeHandler accepts reports only from the certificate-bound member named by them.
func ClusterBondOutcomeHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		member, err := AuthenticateClusterPeer(s, r)
		if err != nil {
			http.Error(w, "peer rejected", http.StatusUnauthorized)
			return
		}
		var report clusterBondOutcomeReport
		decoder := json.NewDecoder(io.LimitReader(r.Body, clusterBondOutcomeLimit+1))
		if decoder.Decode(&report) != nil || decoder.Decode(new(any)) != io.EOF || report.HostID != member.HostID {
			http.Error(w, "invalid bond outcome report", http.StatusBadRequest)
			return
		}
		if err := recordClusterBondOutcomes(s, report); err != nil {
			http.Error(w, "bond outcome unavailable", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// PublishClusterBondOutcomes sends durable local child receipts to the master.
func PublishClusterBondOutcomes(ctx context.Context, s *Store) error {
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	outcomes, err := engine.LocalBondOutcomes()
	if err != nil {
		return err
	}
	current := outcomes[:0]
	for _, outcome := range outcomes {
		if outcome.ClusterID == membership.ClusterID {
			current = append(current, outcome)
		}
	}
	outcomes = current
	if len(outcomes) == 0 {
		return nil
	}
	report := clusterBondOutcomeReport{ClusterID: membership.ClusterID, HostID: s.State.HostID, MembershipGeneration: membership.Generation, Outcomes: outcomes}
	send := func(report clusterBondOutcomeReport) error { return recordClusterBondOutcomes(s, report) }
	if membership.MasterHostID != s.State.HostID {
		master, err := ClusterMasterURL(s)
		if err != nil {
			return err
		}
		client, err := ClusterPeerClient(s, master)
		if err != nil {
			return err
		}
		defer client.CloseIdleConnections()
		send = func(report clusterBondOutcomeReport) error {
			b, err := json.Marshal(report)
			if err != nil || len(b) > clusterBondOutcomeLimit {
				return errors.New("bond outcome report exceeds its limit")
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(master, "/")+clusterBondOutcomePath, bytes.NewReader(b))
			if err != nil {
				return err
			}
			req.Header.Set("Content-Type", "application/json")
			response, err := client.Do(req)
			if err != nil {
				return err
			}
			defer response.Body.Close()
			if response.StatusCode != http.StatusNoContent {
				return fmt.Errorf("cluster master refused bond outcomes (%d)", response.StatusCode)
			}
			return nil
		}
	}
	if err := send(report); err != nil {
		return err
	}
	report.Outcomes = nil
	if authority, authorityErr := localBondAuthority(s); authorityErr == nil {
		desired := map[string]protocol.BondRegistration{}
		for _, registration := range authority {
			if !registration.Tombstone {
				desired[registration.Bond.ID] = registration
			}
		}
		observed := map[string]bool{}
		for _, outcome := range outcomes {
			registration, ok := desired[outcome.BondID]
			if !ok || observed[outcome.BondID] || outcome.Action != "create" && outcome.Action != "update" || outcome.Status != "succeeded" || outcome.Generation != registration.Bond.Generation {
				continue
			}
			observed[outcome.BondID] = true
			status, observeErr := observeLocalManagedBond(ctx, engine, outcome.BondID, s.State.HostID)
			if observeErr != nil {
				status = protocol.BondStatus{BondID: outcome.BondID, HostID: s.State.HostID, Device: outcome.Device, OperationID: outcome.OperationID, Action: outcome.Action, Generation: outcome.Generation, Status: "unknown", Health: "unknown", Error: "bond state is unavailable", ObservedAt: time.Now().UTC()}
			} else {
				status.OperationID, status.Action, status.Generation, status.AppliedRevision = outcome.OperationID, outcome.Action, outcome.Generation, outcome.Generation
			}
			report.Observations = append(report.Observations, status)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(report.Observations) == 0 {
		return nil
	}
	return send(report)
}

var beforeClusterBondAuthorityLock atomic.Pointer[func()]

// ClusterBondAuthority projects desired bonds and the master's durable child outcomes.
func ClusterBondAuthority(s *Store) ([]protocol.BondRegistration, error) {
	if hook := beforeClusterBondAuthorityLock.Load(); hook != nil {
		(*hook)()
	}
	clusterBondOutcomeMu.Lock()
	defer clusterBondOutcomeMu.Unlock()
	return clusterBondAuthorityLocked(s, vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)))
}

func clusterBondAuthorityLocked(s *Store, engine *vmhost.ManagedEngine) ([]protocol.BondRegistration, error) {
	bonds, err := engine.AppliedBondsForCluster(s.State.ClusterID)
	if err != nil {
		return nil, err
	}
	state, err := loadClusterBondOutcomes(s)
	if err != nil {
		return nil, err
	}
	byID := map[string]int{}
	for i := range bonds {
		bonds[i].MemberAccess = nil
		bonds[i].Observations = nil
		bonds[i].Reservations = nil
		bonds[i].EjectedBindings = nil
		byID[bonds[i].Bond.ID] = i
	}
	for key, generation := range state.EjectedBindings {
		parts := strings.Split(key, ":")
		if len(parts) != 2 {
			return nil, errors.New("stored bond retirement identity is invalid")
		}
		i, ok := byID[parts[0]]
		if !ok || !bondOutcomeID.MatchString(parts[1]) || generation == 0 || generation > bonds[i].Bond.Generation {
			return nil, errors.New("stored bond retirement conflicts with desired authority")
		}
		if bonds[i].EjectedBindings == nil {
			bonds[i].EjectedBindings = map[string]uint64{}
		}
		bonds[i].EjectedBindings[parts[1]] = generation
	}
	for key, reservation := range state.Reservations {
		i, ok := byID[reservation.BondID]
		if !ok || key != reservation.HostID+":"+reservation.OperationID || reservation.Valid() != nil || reservation.Generation > bonds[i].Bond.Generation {
			return nil, errors.New("stored bond reservation conflicts with desired authority")
		}
		if reservation.Status == "pending" {
			current := false
			for _, binding := range bonds[i].Bond.Bindings {
				current = current || reflect.DeepEqual(binding, reservation.Binding)
			}
			if retirement, ok := retiringBondRequest(bonds[i], reservation.HostID); ok {
				current = current || bondReservationMatchesRetirement(retirement, reservation)
			}
			if !current || reservation.Generation != bonds[i].Bond.Generation {
				return nil, errors.New("pending bond reservation binding changed")
			}
		}
		outcome, hasOutcome := state.Outcomes[key]
		terminal := hasOutcome && (outcome.Status == "succeeded" || outcome.Status == "failed")
		if reservation.Status == "completed" != terminal {
			return nil, errors.New("bond reservation settlement is inconsistent")
		}
		bonds[i].Reservations = append(bonds[i].Reservations, reservation)
	}
	for key, outcome := range state.Outcomes {
		i, ok := byID[outcome.BondID]
		reservation, reserved := state.Reservations[key]
		if !ok || !reserved || key != outcome.HostID+":"+outcome.OperationID || !validReservedBondOutcome(outcome, bonds[i], reservation) {
			return nil, errors.New("stored bond outcome conflicts with desired authority")
		}
		bonds[i].MemberAccess = append(bonds[i].MemberAccess, outcome)
	}
	for i := range bonds {
		sort.Slice(bonds[i].Reservations, func(a, b int) bool {
			x, y := bonds[i].Reservations[a], bonds[i].Reservations[b]
			if x.HostID != y.HostID {
				return x.HostID < y.HostID
			}
			return x.OperationID < y.OperationID
		})
		sort.Slice(bonds[i].MemberAccess, func(a, b int) bool {
			x, y := bonds[i].MemberAccess[a], bonds[i].MemberAccess[b]
			if x.HostID != y.HostID {
				return x.HostID < y.HostID
			}
			return x.OperationID < y.OperationID
		})
	}
	return bonds, nil
}

// ClusterBondInventory overlays transient health without altering signed outcomes.
func ClusterBondInventory(s *Store) ([]protocol.BondRegistration, error) {
	bonds, err := ClusterBondAuthority(s)
	if err != nil {
		return nil, err
	}
	membership, err := Membership(s)
	if err != nil {
		return nil, err
	}
	clusterBondOutcomeMu.Lock()
	defer clusterBondOutcomeMu.Unlock()
	byID := map[string]int{}
	for i := range bonds {
		byID[bonds[i].Bond.ID] = i
	}
	for key, observation := range clusterBondObservations[s.dir] {
		i, ok := byID[observation.BondID]
		if !ok || bonds[i].Tombstone {
			delete(clusterBondObservations[s.dir], key)
			continue
		}
		receipts := map[string]protocol.BondStatus{}
		for _, outcome := range bonds[i].MemberAccess {
			receipts[outcome.HostID+":"+outcome.OperationID] = outcome
		}
		if key != observation.HostID+":"+observation.BondID || !validClusterBondObservation(observation, bonds[i], observation.HostID, receipts) {
			delete(clusterBondObservations[s.dir], key)
			continue
		}
		bonds[i].Observations = append(bonds[i].Observations, observation)
	}
	for i := range bonds {
		bonds[i].Status, bonds[i].Error = bondHostSettlementWithMembership(bonds[i], membership)
		sort.Slice(bonds[i].Observations, func(a, b int) bool { return bonds[i].Observations[a].HostID < bonds[i].Observations[b].HostID })
	}
	return bonds, nil
}

// bondHostSettlement only treats exact terminal native receipts as completion.
// The signed desired record remains succeeded independently of this projection.
func bondHostSettlement(registration protocol.BondRegistration) (string, string) {
	return bondHostSettlementWithMembership(registration, protocol.ClusterMembership{})
}

func bondOutcomeMatchesOperation(registration protocol.BondRegistration, outcome protocol.BondStatus, host, action string, generation uint64, device string) bool {
	if outcome.BondID != registration.Bond.ID || outcome.ClusterID != "" && outcome.ClusterID != registration.Bond.ClusterID || outcome.HostID != host || outcome.Action != action || outcome.Generation != generation || outcome.Device != device {
		return false
	}
	if outcome.OperationID == bondChildOperation(registration.Bond.ID, host, action, generation) {
		return true
	}
	for _, reservation := range registration.Reservations {
		if reservation.OperationID == outcome.OperationID && reservation.BondID == outcome.BondID && reservation.HostID == host && reservation.Action == action && reservation.Generation == generation && reservation.Binding.Device == device {
			return true
		}
	}
	return false
}

func bondBindingEjected(registration protocol.BondRegistration, membership protocol.ClusterMembership, host string, generation uint64) bool {
	if member, ok := clusterMemberByID(membership, host); ok && member.Status == "ejected" {
		return true
	}
	return registration.EjectedBindings[host] >= generation && generation != 0
}

// A later removal covers only earlier native bindings, never a subsequent re-add.
func bondFormerHostsRetired(registration protocol.BondRegistration, membership protocol.ClusterMembership) bool {
	bound := map[string]bool{}
	for _, binding := range registration.Bond.Bindings {
		bound[binding.HostID] = true
	}
	for _, outcome := range registration.MemberAccess {
		if outcome.Status != "succeeded" || outcome.Action != "create" && outcome.Action != "update" || outcome.Generation >= registration.Bond.Generation || bound[outcome.HostID] {
			continue
		}
		if bondBindingEjected(registration, membership, outcome.HostID, outcome.Generation) {
			continue
		}
		retired := false
		for _, receipt := range registration.MemberAccess {
			if receipt.Generation > outcome.Generation && receipt.Generation <= registration.Bond.Generation && bondOutcomeMatchesOperation(registration, receipt, outcome.HostID, "remove", receipt.Generation, outcome.Device) && receipt.Status == "succeeded" && receipt.Error == "" && receipt.AppliedRevision == 0 && !receipt.Usable {
				retired = true
				break
			}
		}
		if !retired {
			return false
		}
	}
	return true
}

func bondHostSettlementWithMembership(registration protocol.BondRegistration, membership protocol.ClusterMembership) (string, string) {
	action := "create"
	if registration.Tombstone {
		action = "remove"
	} else if registration.Bond.Generation > 1 {
		action = "update"
	}
	if !bondFormerHostsRetired(registration, membership) {
		return "needs_attention", "a former bond host still requires retirement"
	}
	for _, binding := range registration.Bond.Bindings {
		if action == "remove" && bondBindingEjected(registration, membership, binding.HostID, registration.Bond.Generation-1) {
			continue
		}
		found := false
		for _, outcome := range registration.MemberAccess {
			if !bondOutcomeMatchesOperation(registration, outcome, binding.HostID, action, registration.Bond.Generation, binding.Device) {
				continue
			}
			if outcome.Status == "succeeded" && outcome.Error == "" && (action == "remove" && outcome.AppliedRevision == 0 || action != "remove" && outcome.AppliedRevision == registration.Bond.Generation) {
				found = true
			}
		}
		if !found {
			return "needs_attention", "The bond is saved. Waiting for the hosts to apply it."
		}
	}
	return "succeeded", ""
}

// bondHostChangeResolved permits explicit repair only after every current native effect is known.
func bondHostChangeResolved(registration protocol.BondRegistration, membership protocol.ClusterMembership) bool {
	action := "create"
	if registration.Tombstone {
		action = "remove"
	} else if registration.Bond.Generation > 1 {
		action = "update"
	}
	if !bondFormerHostsRetired(registration, membership) {
		return false
	}
	for _, binding := range registration.Bond.Bindings {
		if action == "remove" && bondBindingEjected(registration, membership, binding.HostID, registration.Bond.Generation-1) {
			continue
		}
		found := false
		for _, outcome := range registration.MemberAccess {
			if !bondOutcomeMatchesOperation(registration, outcome, binding.HostID, action, registration.Bond.Generation, binding.Device) {
				continue
			}
			found = found || outcome.Status == "succeeded" && outcome.Error == "" && (action == "remove" && outcome.AppliedRevision == 0 || action != "remove" && outcome.AppliedRevision == registration.Bond.Generation) || outcome.Status == "failed" && outcome.AppliedRevision == 0 && !outcome.Usable && (outcome.Effect == "not-applied" || action == "update" && outcome.Effect == "rolled-back")
		}
		if !found {
			return false
		}
	}
	return true
}

func validBondEjectedBindings(registration protocol.BondRegistration) bool {
	for host, generation := range registration.EjectedBindings {
		if !bondOutcomeID.MatchString(host) || generation == 0 || generation > registration.Bond.Generation {
			return false
		}
	}
	return true
}

func validateClusterBondAdoptionMembership(replica protocol.ClusterAuthorityReplica) error {
	seen := map[string]bool{}
	for _, registration := range replica.Bonds {
		if registration.Bond.Valid() != nil || !validBondPrevious(registration) || !validBondEjectedBindings(registration) || registration.Bond.ClusterID != replica.ClusterID || registration.Status != "succeeded" || len(registration.Observations) != 0 || seen[registration.Bond.ID] {
			return errors.New("replicated bond authority is invalid")
		}
		seen[registration.Bond.ID] = true
		for _, binding := range registration.Bond.Bindings {
			member, ok := clusterMemberByID(replica.Membership, binding.HostID)
			if !registration.Tombstone && (!ok || member.Status != "ready" && member.Status != "ejected") {
				return errors.New("replicated bond references a nonmember host")
			}
		}
		for host := range registration.EjectedBindings {
			if _, ok := clusterMemberByID(replica.Membership, host); !ok {
				return errors.New("replicated bond retirement references a nonmember host")
			}
		}
	}
	return nil
}

// completedBondCreates replays settled create, update and removal outcomes after
// Controller disconnection or Core restart.
func completedBondCreates(s *Store) ([]protocol.Result, error) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return nil, err
	}
	registrations, err := ClusterBondInventory(s)
	if err != nil {
		return nil, err
	}
	var results []protocol.Result
	for _, registration := range registrations {
		if registration.Status != "succeeded" || registration.OperationID == "" {
			continue
		}
		copy := registration
		results = append(results, protocol.Result{OperationID: registration.OperationID, Status: "succeeded", Bond: &copy, ObservedAt: time.Now().UTC()})
	}
	return results, nil
}

// adoptClusterBondAuthority installs the signed desired receipts and child outcomes
// before a promotion publishes this host as master. A recorded transfer retries it.
func adoptClusterBondAuthority(ctx context.Context, s *Store, replica protocol.ClusterAuthorityReplica) error {
	if replica.ClusterID != s.State.ClusterID || replica.Membership.ClusterID != replica.ClusterID || replica.Membership.MasterHostID != replica.MasterHostID {
		return errors.New("replicated bond authority has the wrong cluster")
	}
	if err := validateClusterBondAdoptionMembership(replica); err != nil {
		return err
	}
	state := clusterBondOutcomeState{ClusterID: replica.ClusterID, Outcomes: map[string]protocol.BondStatus{}, Reservations: map[string]protocol.BondChildReservation{}, EjectedBindings: map[string]uint64{}}
	for _, registration := range replica.Bonds {
		for host, generation := range registration.EjectedBindings {
			state.EjectedBindings[registration.Bond.ID+":"+host] = generation
		}
		for _, reservation := range registration.Reservations {
			key := reservation.HostID + ":" + reservation.OperationID
			if reservation.Valid() != nil || reservation.BondID != registration.Bond.ID || reservation.Generation > registration.Bond.Generation {
				return errors.New("replicated bond reservation is invalid")
			}
			if _, duplicate := state.Reservations[key]; duplicate {
				return errors.New("replicated bond reservation is duplicated")
			}
			if reservation.Status == "pending" {
				current := false
				for _, binding := range registration.Bond.Bindings {
					current = current || reflect.DeepEqual(binding, reservation.Binding)
				}
				if retirement, ok := retiringBondRequest(registration, reservation.HostID); ok {
					current = current || bondReservationMatchesRetirement(retirement, reservation)
				}
				if !current || reservation.Generation != registration.Bond.Generation || reservation.MembershipGeneration != replica.Membership.Generation {
					return errors.New("replicated pending bond reservation is stale")
				}
			}
			state.Reservations[key] = reservation
		}
		for _, outcome := range registration.MemberAccess {
			key := outcome.HostID + ":" + outcome.OperationID
			reservation, reserved := state.Reservations[key]
			if !reserved || !validReservedBondOutcome(outcome, registration, reservation) {
				return errors.New("replicated bond child outcome is invalid")
			}
			if _, duplicate := state.Outcomes[key]; duplicate {
				return errors.New("replicated bond child outcome is duplicated")
			}
			state.Outcomes[key] = outcome
		}
	}
	for key, reservation := range state.Reservations {
		outcome, ok := state.Outcomes[key]
		terminal := ok && (outcome.Status == "succeeded" || outcome.Status == "failed")
		if (reservation.Status == "completed") != terminal {
			return errors.New("replicated bond reservation settlement is invalid")
		}
	}
	b, err := json.Marshal(state)
	if err != nil || len(b) > clusterBondOutcomeLimit {
		return errors.New("replicated bond outcomes exceed their limit")
	}
	clusterBondOutcomeMu.Lock()
	previous, err := loadClusterBondOutcomes(s)
	if err == nil {
		for key, old := range previous.Reservations {
			next, ok := state.Reservations[key]
			oldStatus, nextStatus := old.Status, next.Status
			old.Status, next.Status = "", ""
			if !ok || !reflect.DeepEqual(old, next) || oldStatus == "completed" && nextStatus != "completed" {
				err = errors.New("local bond reservations conflict with the replica")
				break
			}
		}
	}
	if err == nil {
		for key, generation := range previous.EjectedBindings {
			if state.EjectedBindings[key] < generation {
				err = errors.New("local bond retirement conflicts with the replica")
				break
			}
		}
	}
	if err == nil {
		for key, old := range previous.Outcomes {
			next, ok := state.Outcomes[key]
			if !ok || old.BondID != next.BondID || old.HostID != next.HostID || old.Action != next.Action || old.Generation != next.Generation || old.Device != next.Device || (old.Status == "succeeded" || old.Status == "failed") && !reflect.DeepEqual(old, next) {
				err = errors.New("local bond outcomes conflict with the replica")
				break
			}
		}
	}
	clusterBondOutcomeMu.Unlock()
	if err != nil {
		return err
	}
	if err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AdoptBondAuthority(ctx, replica.ClusterID, replica.MasterHostID, replica.Bonds); err != nil {
		return err
	}
	clusterBondOutcomeMu.Lock()
	defer clusterBondOutcomeMu.Unlock()
	current, err := loadClusterBondOutcomes(s)
	if err != nil || !reflect.DeepEqual(current, previous) {
		return errors.New("local bond outcomes changed during authority adoption")
	}
	if len(state.Outcomes) == 0 && len(state.Reservations) == 0 && len(state.EjectedBindings) == 0 {
		return nil
	}
	return saveClusterBondOutcomes(s, state)
}
