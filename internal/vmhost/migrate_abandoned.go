// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const migrationAbandonedStage = "migration-abandoned"

// FenceAbandonedClusterImport seals an exact provisional import before an ejected host
// removes its stopped definition. The existing migration journal remains a terminal
// cancellation receipt, including after AbortMigratedVM archives it. The caller must
// prove the provisional operation/spec from its verified old-cluster authority replica.
func (e *ManagedEngine) FenceAbandonedClusterImport(ctx context.Context, operationID string, spec protocol.VMCreateSpec) error {
	if !clusterImportOperationMatches(operationID, spec.ID) || protocol.ValidateVMSpec(spec) != nil {
		return errors.New("invalid provisional VM import identity")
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
	id := MigrationJournalID(operationID)
	var arrival *managedJournal
	for i := range js {
		j := &js[i]
		if j.Command.OperationID == id {
			if j.Command.Kind != "vm-update" || j.Command.VM == nil || !reflect.DeepEqual(*j.Command.VM, spec) {
				return errors.New("provisional VM import journal does not match its authority")
			}
			arrival = j
		}
	}
	cancelled := arrival != nil && arrival.Stage == migrationAbandonedStage
	if current, err := managedCurrent(js, spec.ID); err == nil {
		carriedProjection := cancelled && current.projectionView && current.Command.VM.Revision < spec.Revision
		if !carriedProjection && (current.Command.OperationID != id || !reflect.DeepEqual(*current.Command.VM, spec)) {
			return errors.New("VM current definition no longer matches its provisional import")
		}
	}
	state, err := MigrationDomainState(ctx, spec.ID)
	if err != nil {
		return err
	}
	if state != "absent" && state != "shut off" {
		return errors.New("VM " + spec.ID + " is " + state + "; its provisional import cannot be abandoned")
	}
	if arrival == nil && state != "absent" {
		return errors.New("VM native definition has no matching provisional import journal")
	}
	if arrival == nil {
		// An archive is never listed, so its one-off read keeps no decoded copy.
		archived, err := (&ManagedEngine{stateDir: migrationArchiveDir(e.stateDir, operationID)}).readJournal(id + ".json")
		if err == nil && archived.Stage == migrationAbandonedStage {
			if archived.Command.VM == nil || !reflect.DeepEqual(*archived.Command.VM, spec) {
				return errors.New("abandoned VM import receipt does not match its authority")
			}
			return nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if arrival == nil {
		arrival = &managedJournal{Command: protocol.Command{OperationID: id, Kind: "vm-update", VM: &spec}}
	}
	arrival.ClusterImportOperationID = operationID
	arrival.Stage = migrationAbandonedStage
	arrival.Result = protocol.Result{OperationID: id, Status: "failed", Error: "VM move abandoned because the host was removed from the cluster", ObservedAt: time.Now().UTC()}
	return e.save(*arrival)
}

// Called under the same managed lock as definition/adoption. Keeping the terminal
// journal in the existing migration archive prevents a delayed old request from
// recreating a definition after cleanup, including after this host takes a new cluster ID.
func (e *ManagedEngine) clusterImportAbandoned(operationID string) (bool, error) {
	name := MigrationJournalID(operationID) + ".json"
	for _, stateDir := range []string{e.stateDir, migrationArchiveDir(e.stateDir, operationID)} {
		j, err := (&ManagedEngine{stateDir: stateDir, cacheJournals: e.cacheJournals && stateDir == e.stateDir}).readJournal(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if j.Stage == migrationAbandonedStage && j.Result.Status == "failed" {
			return true, nil
		}
	}
	return false, nil
}

func clusterImportOperationMatches(operationID, vmID string) bool {
	if !strings.HasPrefix(operationID, "storage-import-") {
		return false
	}
	prefix := "storage-import-" + vmID + "-"
	if !uuidPattern.MatchString(vmID) || !strings.HasPrefix(operationID, prefix) || len(operationID) != len(prefix)+12 {
		return false
	}
	_, err := strconv.ParseUint(strings.TrimPrefix(operationID, prefix), 16, 64)
	return err == nil
}

// CheckClusterImportLeaveAuthority prevents missing/stale replica authority from silently
// rehoming an unconfirmed recovery arrival. A later successful ordinary definition is
// unaffected; the original import is no longer current. Exact cancellation and cleanup
// must finish first for any arrival still pending or current.
func (e *ManagedEngine) CheckClusterImportLeaveAuthority(ctx context.Context) error {
	if _, err := os.Stat(e.stateDir); errors.Is(err, os.ErrNotExist) {
		return nil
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
	for _, j := range js {
		if j.ClusterImportOperationID == "" || j.Command.VM == nil {
			continue
		}
		current, err := managedCurrent(js, j.Command.VM.ID)
		if j.Result.Status != "succeeded" || err == nil && current.Command.OperationID == j.Command.OperationID {
			return errors.New("provisional VM import " + j.Command.VM.ID + " has no completed cleanup under verified cluster authority")
		}
	}
	return nil
}
