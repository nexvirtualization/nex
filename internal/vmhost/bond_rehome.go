// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type retainedBondRehome struct {
	OldCluster   string             `json:"old_cluster"`
	NewCluster   string             `json:"new_cluster"`
	HostID       string             `json:"host_id"`
	Pairs        []retainedBondPair `json:"pairs"`
	PreviousHash string             `json:"previous_hash,omitempty"`
	OperationID  string             `json:"operation_id,omitempty"`
}

type retainedBondPair struct {
	Old protocol.Bond `json:"old"`
	New protocol.Bond `json:"new"`
}

func retainedBondRehomePath(e *ManagedEngine) string {
	return filepath.Join(filepath.Dir(e.stateDir), "network/bond-rehome.json")
}

func decodeRetainedBondRehome(b []byte) (*retainedBondRehome, error) {
	if len(b) > protocol.ClusterReplicaLimit {
		return nil, errors.New("retained bond rehome authority is unavailable")
	}
	var marker retainedBondRehome
	if json.Unmarshal(b, &marker) != nil || marker.OldCluster == "" || marker.NewCluster == "" || marker.OldCluster == marker.NewCluster || marker.HostID == "" || len(marker.Pairs) > 1024 {
		return nil, errors.New("retained bond rehome authority is invalid")
	}
	seen := map[string]bool{}
	for _, pair := range marker.Pairs {
		old := pair.Old
		old.ClusterID = marker.NewCluster
		if pair.Old.Valid() != nil || pair.New.Valid() != nil || pair.Old.ClusterID != marker.OldCluster || pair.New.ClusterID != marker.NewCluster || !reflect.DeepEqual(old, pair.New) || seen[pair.Old.ID] || len(pair.Old.Bindings) != 1 || pair.Old.Bindings[0].HostID != marker.HostID {
			return nil, errors.New("retained bond rehome identity is invalid")
		}
		seen[pair.Old.ID] = true
	}
	return &marker, nil
}

type retainedBondHop struct {
	Hash   string
	Marker retainedBondRehome
}

func loadRetainedBondRehomeChain(e *ManagedEngine) ([]retainedBondHop, error) {
	byHash := map[string]retainedBondRehome{}
	load := func(path, expected string) error {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		hash := hex.EncodeToString(sum[:])
		if expected != "" && expected != hash {
			return errors.New("retained bond hop digest changed")
		}
		marker, err := decodeRetainedBondRehome(b)
		if err != nil {
			return err
		}
		if _, duplicate := byHash[hash]; duplicate {
			return errors.New("retained bond hop is duplicated")
		}
		byHash[hash] = *marker
		return nil
	}
	if info, err := os.Lstat(retainedBondRehomePath(e)); err == nil {
		if !info.Mode().IsRegular() {
			return nil, errors.New("invalid retained bond root file")
		}
		if err := load(retainedBondRehomePath(e), ""); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	dir := filepath.Join(filepath.Dir(e.stateDir), "network/bond-rehome-hops")
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(entries) > 1024 {
		return nil, errors.New("retained bond rehome chain exceeds its limit")
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || len(name) != 69 || !strings.HasSuffix(name, ".json") {
			return nil, errors.New("invalid retained bond hop file")
		}
		if err := load(filepath.Join(dir, name), strings.TrimSuffix(name, ".json")); err != nil {
			return nil, err
		}
	}
	if len(byHash) == 0 {
		return nil, nil
	}
	children := map[string]string{}
	root := ""
	for hash, marker := range byHash {
		if marker.PreviousHash == "" {
			if root != "" {
				return nil, errors.New("retained bond rehome chain has multiple roots")
			}
			root = hash
		} else {
			if _, exists := byHash[marker.PreviousHash]; !exists || children[marker.PreviousHash] != "" {
				return nil, errors.New("retained bond rehome chain is incomplete or branched")
			}
			children[marker.PreviousHash] = hash
		}
	}
	if root == "" {
		return nil, errors.New("retained bond rehome chain has no root")
	}
	chain := make([]retainedBondHop, 0, len(byHash))
	seen := map[string]bool{}
	for hash := root; hash != ""; hash = children[hash] {
		if seen[hash] {
			return nil, errors.New("retained bond rehome chain contains a cycle")
		}
		seen[hash] = true
		marker := byHash[hash]
		if len(chain) != 0 {
			previous := chain[len(chain)-1].Marker
			if previous.NewCluster != marker.OldCluster || previous.HostID != marker.HostID {
				return nil, errors.New("retained bond rehome chain is discontinuous")
			}
		}
		chain = append(chain, retainedBondHop{Hash: hash, Marker: marker})
	}
	if len(chain) != len(byHash) {
		return nil, errors.New("retained bond rehome chain is disconnected")
	}
	return chain, nil
}

func loadRetainedBondRehome(e *ManagedEngine) (*retainedBondRehome, error) {
	chain, err := loadRetainedBondRehomeChain(e)
	if err != nil || len(chain) == 0 {
		return nil, err
	}
	return &chain[len(chain)-1].Marker, nil
}

// retainedBondRehomeRank finds the latest exact predecessor with uninterrupted
// physical binding identity through every subsequent committed hop.
func retainedBondRehomeRank(e *ManagedEngine, old, desired protocol.Bond, hostID string) int {
	chain, err := loadRetainedBondRehomeChain(e)
	if err != nil || len(chain) == 0 || chain[len(chain)-1].Marker.NewCluster != desired.ClusterID || old.ID != desired.ID || old.Mode != desired.Mode {
		return -1
	}
	var binding *protocol.BondBinding
	for i := range old.Bindings {
		if old.Bindings[i].HostID == hostID {
			binding = &old.Bindings[i]
			break
		}
	}
	if binding == nil {
		return -1
	}
	matchesDesired := false
	for _, b := range desired.Bindings {
		if b.HostID == hostID && reflect.DeepEqual(b, *binding) {
			matchesDesired = true
		}
	}
	if !matchesDesired {
		return -1
	}
	for i := len(chain) - 1; i >= 0; i-- {
		marker := chain[i].Marker
		if marker.HostID != hostID {
			return -1
		}
		var pair *retainedBondPair
		for j := range marker.Pairs {
			if marker.Pairs[j].Old.ID == old.ID {
				pair = &marker.Pairs[j]
				break
			}
		}
		if pair == nil || pair.Old.Mode != old.Mode || !reflect.DeepEqual(pair.Old.Bindings[0], *binding) {
			return -1
		}
		if i == len(chain)-1 && desired.Generation < pair.New.Generation {
			return -1
		}
		if marker.OldCluster == old.ClusterID && old.Generation <= pair.Old.Generation {
			return i
		}
	}
	return -1
}

func retainedBondRehomeMatches(e *ManagedEngine, old, desired protocol.Bond, hostID string) bool {
	return retainedBondRehomeRank(e, old, desired, hostID) >= 0
}

func (e *ManagedEngine) exportRetainedLocalBondsLocked(ctx context.Context, js []managedJournal, oldCluster, hostID string) ([]protocol.BondRegistration, error) {
	if oldCluster == "" || hostID == "" {
		return nil, errors.New("retained bond source identity is unavailable")
	}
	var scoped []managedJournal
	for _, j := range js {
		if j.Command.Bond == nil || j.Command.Bond.Bond.ClusterID == oldCluster {
			scoped = append(scoped, j)
		}
	}
	bonds, err := appliedBondProjection(scoped)
	if err != nil {
		return nil, err
	}
	out := []protocol.BondRegistration{}
	active := map[string]bool{}
	for _, registration := range bonds {
		if registration.Tombstone {
			continue
		}
		if registration.Bond.ClusterID != oldCluster || len(registration.Bond.Bindings) != 1 || registration.Bond.Bindings[0].HostID != hostID {
			return nil, errors.New("retained bond is not owned solely by this host")
		}
		if registration.Previous != nil {
			for _, binding := range registration.Previous.Bindings {
				if binding.HostID != hostID {
					return nil, errors.New("retained bond has foreign predecessor bindings")
				}
			}
		}
		status, err := e.observeManagedBondCurrentLocked(ctx, js, registration.Bond, hostID)
		if err != nil {
			return nil, err
		}
		status.ClusterID = registration.Bond.ClusterID
		registration.MemberAccess = []protocol.BondStatus{status}
		out = append(out, registration)
		active[registration.Bond.ID] = true
	}
	local, err := localBondProjection(js, nil)
	if err != nil {
		return nil, err
	}
	created, removed := map[string]uint64{}, map[string]uint64{}
	for _, outcome := range local {
		if outcome.HostID != hostID || outcome.ClusterID != oldCluster {
			continue
		}
		if outcome.Status == "pending" || outcome.Status == "needs_attention" {
			return nil, errors.New("retained bond has unresolved local work")
		}
		if outcome.Status == "succeeded" && (outcome.Action == "create" || outcome.Action == "update") {
			created[outcome.BondID] = max(created[outcome.BondID], outcome.Generation)
		}
		if outcome.Status == "succeeded" && outcome.Action == "remove" {
			removed[outcome.BondID] = max(removed[outcome.BondID], outcome.Generation)
		}
	}
	for id, generation := range created {
		if removed[id] < generation && !active[id] {
			return nil, errors.New("local bond has no matching desired authority")
		}
	}
	return out, nil
}

// ExportRetainedLocalBonds checks exact durable and live local ownership without changing the host.
func (e *ManagedEngine) ExportRetainedLocalBonds(ctx context.Context, oldCluster, hostID string) ([]protocol.BondRegistration, error) {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return nil, err
	}
	return e.exportRetainedLocalBondsLocked(ctx, js, oldCluster, hostID)
}

// AdoptRetainedLocalBonds records an accepted cluster rehome without rewriting native predecessor journals.
func (e *ManagedEngine) AdoptRetainedLocalBonds(ctx context.Context, oldCluster, newCluster, hostID string, records []protocol.BondRegistration) error {
	if oldCluster == "" || newCluster == "" || oldCluster == newCluster || hostID == "" {
		return errors.New("invalid retained bond rehome identity")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return err
	}
	old, err := e.exportRetainedLocalBondsLocked(ctx, js, oldCluster, hostID)
	if err != nil {
		return err
	}
	if len(old) != len(records) {
		return errors.New("retained bond set changed before rehome")
	}
	marker := retainedBondRehome{OldCluster: oldCluster, NewCluster: newCluster, HostID: hostID}
	for _, previous := range old {
		found := false
		for _, current := range records {
			want := previous.Bond
			want.ClusterID = newCluster
			if current.OperationID == previous.OperationID && current.Status == "succeeded" && !current.Tombstone && reflect.DeepEqual(current.Bond, want) {
				marker.Pairs = append(marker.Pairs, retainedBondPair{Old: previous.Bond, New: current.Bond})
				found = true
				break
			}
		}
		if !found {
			return errors.New("retained bond identity changed before rehome")
		}
	}
	return e.saveRetainedBondRehome(marker)
}

func (e *ManagedEngine) saveRetainedBondRehome(marker retainedBondRehome) error {
	oldCluster, hostID := marker.OldCluster, marker.HostID
	chain, err := loadRetainedBondRehomeChain(e)
	if err != nil {
		return err
	}
	path := retainedBondRehomePath(e)
	if len(chain) > 0 {
		last := chain[len(chain)-1]
		previous := last.Marker
		previous.PreviousHash = ""
		if reflect.DeepEqual(previous, marker) {
			return nil
		}
		if last.Marker.NewCluster != oldCluster || last.Marker.HostID != hostID {
			return errors.New("retained bond rehome source is not current")
		}
		marker.PreviousHash = last.Hash
	}
	b, err := json.Marshal(marker)
	if err != nil || len(b) > protocol.ClusterReplicaLimit {
		return errors.New("retained bond rehome exceeds its limit")
	}
	if len(chain) > 0 {
		sum := sha256.Sum256(b)
		path = filepath.Join(filepath.Dir(e.stateDir), "network/bond-rehome-hops", hex.EncodeToString(sum[:])+".json")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if existing, err := os.ReadFile(path); err == nil {
		if string(existing) == string(b) {
			return nil
		}
		return errors.New("retained bond rehome marker already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return AtomicWrite(path, b, 0600)
}

// AdoptEjectedLocalBonds preserves locally owned bindings from an authenticated
// source replica before the ejected host clears that replica. The caller pins the
// signed eject operation and source membership throughout this transition.
func (e *ManagedEngine) AdoptEjectedLocalBonds(ctx context.Context, oldCluster, newCluster, hostID, operation string, records []protocol.BondRegistration) error {
	if oldCluster == "" || newCluster == "" || oldCluster == newCluster || hostID == "" || !identifier.MatchString(operation) {
		return errors.New("invalid ejected bond identity")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return err
	}
	marker := retainedBondRehome{OldCluster: oldCluster, NewCluster: newCluster, HostID: hostID, OperationID: operation}
	complete, err := e.EjectedBondRehomeComplete(oldCluster, newCluster, hostID, operation)
	if err != nil {
		return err
	}
	targets := []protocol.BondRegistration{}
	for _, record := range records {
		if record.Tombstone {
			continue
		}
		var binding *protocol.BondBinding
		for i := range record.Bond.Bindings {
			if record.Bond.Bindings[i].HostID == hostID {
				binding = &record.Bond.Bindings[i]
				break
			}
		}
		if binding == nil {
			continue
		}
		if record.Bond.Valid() != nil || record.Bond.ClusterID != oldCluster || record.Status != "succeeded" {
			return errors.New("invalid ejected bond source")
		}
		for _, reservation := range record.Reservations {
			if reservation.HostID == hostID && reservation.Status != "completed" {
				return errors.New("ejected bond has unresolved child reservation")
			}
		}
		receipt := false
		for _, v := range record.MemberAccess {
			if v.HostID == hostID && v.BondID == record.Bond.ID && v.ClusterID == oldCluster && v.Generation == record.Bond.Generation && v.AppliedRevision == record.Bond.Generation && v.Status == "succeeded" && v.Device == binding.Device && v.Error == "" {
				receipt = true
			}
		}
		if !receipt {
			return errors.New("ejected bond has no exact source receipt")
		}
		if !complete {
			if _, err := e.observeManagedBondCurrentLocked(ctx, js, record.Bond, hostID); err != nil {
				return err
			}
		}
		source := record.Bond
		source.Bindings = []protocol.BondBinding{*binding}
		target := source
		target.ClusterID = newCluster
		marker.Pairs = append(marker.Pairs, retainedBondPair{Old: source, New: target})
		sum := sha256.Sum256([]byte("nex-ejected-bond\x00" + operation + "\x00" + source.ID))
		targets = append(targets, protocol.BondRegistration{Bond: target, OperationID: hex.EncodeToString(sum[:]), Status: "succeeded"})
	}
	if err := e.saveRetainedBondRehome(marker); err != nil {
		return err
	}
	for _, target := range targets {
		found := false
		for _, j := range js {
			if j.Command.OperationID == target.OperationID {
				if j.Command.Bond == nil || j.Result.Bond == nil || !reflect.DeepEqual(j.Result.Bond.Bond, target.Bond) || j.Result.Status != "succeeded" {
					return errors.New("ejected bond desired identity conflicts")
				}
				found = true
				break
			}
		}
		if found {
			continue
		}
		action, expected := "create", uint64(0)
		if target.Bond.Generation > 1 {
			action, expected = "update", target.Bond.Generation-1
		}
		request := &protocol.BondRequest{OperationID: target.OperationID, HostID: hostID, Action: action, ExpectedGeneration: expected, Bond: target.Bond}
		if request.Valid() != nil {
			return errors.New("ejected bond target is invalid")
		}
		j := managedJournal{Command: protocol.Command{OperationID: target.OperationID, Kind: "bond-adopt", Bond: request}, Result: protocol.Result{OperationID: target.OperationID, Status: "succeeded", Bond: &target}, Stage: "bond-adopted"}
		if err := e.save(j); err != nil {
			return err
		}
	}
	return nil
}

// EjectedBondRehomeComplete checks the durable transition on an eject retry.
func (e *ManagedEngine) EjectedBondRehomeComplete(oldCluster, newCluster, hostID, operation string) (bool, error) {
	marker, err := loadRetainedBondRehome(e)
	if err != nil || marker == nil {
		return false, err
	}
	if marker.OldCluster != oldCluster || marker.NewCluster != newCluster || marker.HostID != hostID || marker.OperationID != operation {
		return false, nil
	}
	js, err := e.journals()
	if err != nil {
		return false, err
	}
	for _, pair := range marker.Pairs {
		sum := sha256.Sum256([]byte("nex-ejected-bond\x00" + operation + "\x00" + pair.New.ID))
		id := hex.EncodeToString(sum[:])
		found := false
		for _, j := range js {
			if j.Command.OperationID == id && j.Result.Status == "succeeded" && j.Result.Bond != nil && reflect.DeepEqual(j.Result.Bond.Bond, pair.New) {
				found = true
				break
			}
		}
		if !found {
			return false, nil
		}
	}
	return true, nil
}

// RetainedBondRehomeAvailable verifies that a target desired bond is backed by
// the committed local identity marker and current native ownership.
func (e *ManagedEngine) RetainedBondRehomeAvailable(ctx context.Context, desired protocol.Bond, hostID string) (bool, error) {
	if desired.Valid() != nil {
		return false, errors.New("invalid retained bond target")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return false, err
	}
	defer unlock(lock)
	marker, err := loadRetainedBondRehome(e)
	if err != nil {
		return false, err
	}
	if marker == nil || marker.NewCluster != desired.ClusterID || marker.HostID != hostID {
		return false, nil
	}
	found := false
	for _, pair := range marker.Pairs {
		found = found || reflect.DeepEqual(pair.New, desired)
	}
	if !found {
		return false, nil
	}
	js, err := e.journals()
	if err != nil {
		return false, err
	}
	if _, err := e.observeManagedBondCurrentLocked(ctx, js, desired, hostID); err != nil {
		return false, err
	}
	return true, nil
}
