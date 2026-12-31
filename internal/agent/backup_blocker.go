// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"log"
	"maps"
	"slices"
)

// noteBlocker records why a still-pending backup operation is not progressing, in the journal
// entry's Error field. The report sends it as the queued outcome's error, so the Controller task
// shows the reason. An empty reason clears it. Settled entries are left alone.
func noteBlocker(s *Store, id, reason string) {
	if setBlocker(s, id, reason) {
		saveBlockers(s, id)
	}
}

// setBlocker changes the in-memory reason and reports whether it changed.
func setBlocker(s *Store, id, reason string) bool {
	entry, ok := s.State.Journal[id]
	if !ok || entry.Status != "pending" || entry.Error == reason {
		return false
	}
	entry.Error = reason
	s.State.Journal[id] = entry
	return true
}

func saveBlockers(s *Store, what string) {
	if err := s.Save(); err != nil {
		log.Printf("record backup blocker for %s: %v", what, err)
	}
}

// noteQueuedBackupBlockers explains why a pending backup command that was not picked this pass
// is waiting for another run, and clears the note on the one that was picked. A reason a
// dispatch already recorded, such as an unreachable member, is kept. One save covers the pass.
func noteQueuedBackupBlockers(s *Store, picked, active string, noTurn map[string]bool, running ...map[string]bool) {
	changed := false
	// One that waits for a turn or space keeps its reason while it is tried again.
	if reason := s.State.Journal[picked].Error; reason != waitsForBackupTurn && reason != waitsForBackupSpace {
		changed = setBlocker(s, picked, "")
	}
	liveVMs := map[string]bool{}
	for _, live := range running {
		maps.Copy(liveVMs, commandsOfLiveBackupVMs(s.State.Journal, live))
	}
	journal := restoreTargets(s, s.State.Journal, false)
	for id, entry := range journal {
		if slices.ContainsFunc(running, func(live map[string]bool) bool { return live[id] }) {
			continue
		}
		if id == picked || id == active || entry.Status != "pending" || entry.Error != "" || entry.Command == nil || !backupCommand(entry.Command.Kind) {
			continue
		}
		switch {
		case liveVMs[id] && managedCommandVMID(entry.Command) == "":
			changed = setBlocker(s, id, "waiting for another backup or restore of this application to finish") || changed
		case liveVMs[id] || hasEarlierUnsettledBackup(journal, id, entry):
			changed = setBlocker(s, id, "waiting for an earlier backup of this VM to finish") || changed
		case noTurn[id]:
			changed = setBlocker(s, id, waitsForBackupTurn) || changed
		case active != "" && !backupRunsBeside(entry.Command, journal[active].Command):
			changed = setBlocker(s, id, "waiting for another backup or snapshot to finish") || changed
		}
	}
	if changed {
		saveBlockers(s, "queued backups")
	}
}
