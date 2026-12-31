// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type snapshotGrowthPause struct {
	name      string
	storage   string
	shortfall uint64
}

// Engines for recovery and reporting are separate instances in the same Core process.
var snapshotGrowthPauses = struct {
	sync.Mutex
	hosts map[string]map[string]snapshotGrowthPause
}{hosts: make(map[string]map[string]snapshotGrowthPause)}

func (e *ManagedEngine) recordSnapshotGrowthPause(id, name, storage string, shortfall uint64) {
	snapshotGrowthPauses.Lock()
	defer snapshotGrowthPauses.Unlock()
	pauses := snapshotGrowthPauses.hosts[e.stateDir]
	if pauses == nil {
		pauses = make(map[string]snapshotGrowthPause)
		snapshotGrowthPauses.hosts[e.stateDir] = pauses
	}
	pauses[id] = snapshotGrowthPause{name: name, storage: storage, shortfall: shortfall}
}

func (e *ManagedEngine) observeLocalSnapshotGrowthPause(ctx context.Context, js []managedJournal, id string) error {
	current, err := managedCurrent(js, id)
	if err != nil {
		return nil
	}
	vm := *current.Command.VM
	head, err := snapshotGrowthObserve(ctx, js, vm)
	if err == nil && head.Path != "" {
		e.recordSnapshotGrowthPause(id, vm.Name, head.Storage.Name, 0)
	}
	return err
}

func (e *ManagedEngine) clearSnapshotGrowthPause(id string) {
	snapshotGrowthPauses.Lock()
	defer snapshotGrowthPauses.Unlock()
	delete(snapshotGrowthPauses.hosts[e.stateDir], id)
}

func (e *ManagedEngine) retainPausedSnapshotGrowthVMs(ids []string) {
	snapshotGrowthPauses.Lock()
	defer snapshotGrowthPauses.Unlock()
	pauses := snapshotGrowthPauses.hosts[e.stateDir]
	maps.DeleteFunc(pauses, func(id string, _ snapshotGrowthPause) bool {
		return !slices.Contains(ids, id)
	})
}

func (e *ManagedEngine) snapshotGrowthCheck(now time.Time) protocol.Check {
	check := protocol.Check{Name: "snapshot-capacity", Status: "healthy", ObservedAt: now, LastSuccess: &now}
	snapshotGrowthPauses.Lock()
	pauses := maps.Clone(snapshotGrowthPauses.hosts[e.stateDir])
	snapshotGrowthPauses.Unlock()
	if len(pauses) == 0 {
		return check
	}
	check.Status, check.LastSuccess = "failed", nil
	var detailText strings.Builder
	for i, id := range slices.Sorted(maps.Keys(pauses)) {
		pause := pauses[id]
		detail := fmt.Sprintf("VM %q (%s) paused because its compact shared-LVM snapshot layer on %q ran out of space.", pause.name, id, pause.storage)
		if pause.shortfall > 0 {
			detail += fmt.Sprintf(" Free at least %d more bytes in the shared volume group for the next growth step.", pause.shortfall)
		}
		if detailText.Len()+len(detail) > 3800 {
			fmt.Fprintf(&detailText, "%d more VMs are paused for snapshot capacity.", len(pauses)-i)
			break
		}
		detailText.WriteString(detail)
		detailText.WriteByte(' ')
	}
	check.Error = strings.TrimSpace(detailText.String())
	return check
}
