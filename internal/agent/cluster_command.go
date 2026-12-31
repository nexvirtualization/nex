// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var (
	ErrClusterCommandInvalid  = errors.New("invalid cluster command")
	ErrClusterCommandConflict = errors.New("request ID was used with different input")
	ErrClusterCommandNotFound = errors.New("cluster operation not found")
)

// ClusterCommandRequest admits a host-local cluster command into the journal, or reads one back
// by OperationID. Run's Store-owning goroutine serves it, so a command typed at the host
// console runs through the same executors as one the Controller sends.
type ClusterCommandRequest struct {
	Command     *protocol.Command
	OperationID string
	Reply       chan ClusterCommandResponse
}

type ClusterCommandResponse struct {
	Operation ClusterOperation
	// Replayed is true when the command was already journaled with identical input.
	Replayed bool
	Err      error
}

// ClusterOperation is the journal's view of one cluster command.
type ClusterOperation struct {
	OperationID string `json:"operation_id"`
	Kind        string `json:"kind"`
	Status      string `json:"status"`
	Error       string `json:"error"`
}

// JournalOperation is one host journal record exposed by the local and peer journal views.
type JournalOperation struct {
	OperationID string    `json:"operation_id"`
	HostID      string    `json:"host_id"`
	Kind        string    `json:"kind"`
	Status      string    `json:"status"`
	Error       string    `json:"error,omitempty"`
	RequestedAt time.Time `json:"requested_at,omitzero"`
	ObservedAt  time.Time `json:"observed_at,omitzero"`
}

// HostLocalCommandValidator checks a command before local or master-forwarded admission.
type HostLocalCommandValidator func(s *Store, cmd protocol.Command) bool

var (
	hostLocalKindsMu sync.RWMutex
	hostLocalKinds   = map[string]HostLocalCommandValidator{
		"cluster-promote":  validateClusterCommand,
		"cluster-transfer": validateClusterCommand,
		"cluster-join":     validateClusterCommand,
	}
)

// RegisterHostLocalKind registers or replaces a host-local journalable command kind.
func RegisterHostLocalKind(kind string, validate HostLocalCommandValidator) {
	hostLocalKindsMu.Lock()
	hostLocalKinds[kind] = validate
	hostLocalKindsMu.Unlock()
}

func validateClusterCommand(_ *Store, cmd protocol.Command) bool {
	return cmd.Cluster != nil && cmd.Cluster.Valid() == nil
}

// commandsEqualForReplay compares an incoming command with an already-journaled one for the same
// operation_id. For vm-update, Revision and NormalizeNICs are derived from the VM's current record
// at submission time, so a retry after the edit succeeded recomputes them; every client-supplied
// VM field must still match byte-for-byte. A folder is Core's choice, made when the command is
// journaled (withVMFolder): a create's folder and an edit sent without one are not compared.
func commandsEqualForReplay(oldCmd, newCmd *protocol.Command) bool {
	if oldCmd == nil || newCmd == nil {
		return oldCmd == newCmd
	}
	if oldCmd.Kind == "vm-create" && newCmd.Kind == "vm-create" && oldCmd.VM != nil && newCmd.VM != nil {
		cmpCmd, cmpVM := *newCmd, *newCmd.VM
		cmpVM.Folder, cmpCmd.VM = oldCmd.VM.Folder, &cmpVM
		newCmd = &cmpCmd
	}
	// A retried import keeps the file its request chose: the master derives the path again from a
	// library that may have changed since.
	if oldCmd.Kind == "iso-import" && newCmd.Kind == "iso-import" && oldCmd.Media != nil && newCmd.Media != nil {
		cmpCmd, cmpMedia := *newCmd, *newCmd.Media
		cmpMedia.ID, cmpMedia.File = oldCmd.Media.ID, oldCmd.Media.File
		cmpCmd.Media = &cmpMedia
		newCmd = &cmpCmd
	}
	if oldCmd.Kind == "vm-update" && newCmd.Kind == "vm-update" && oldCmd.VM != nil && newCmd.VM != nil {
		cmpCmd := *newCmd
		cmpVM := *newCmd.VM
		cmpVM.Revision = oldCmd.VM.Revision
		if cmpVM.Folder == "" {
			cmpVM.Folder = oldCmd.VM.Folder
		}
		cmpCmd.VM = &cmpVM
		cmpCmd.NormalizeNICs = oldCmd.NormalizeNICs
		a, _ := json.Marshal(oldCmd)
		b, _ := json.Marshal(&cmpCmd)
		return string(a) == string(b)
	}
	a, _ := json.Marshal(oldCmd)
	b, _ := json.Marshal(newCmd)
	return string(a) == string(b)
}

// acceptClusterCommand runs only on Run's Store-owning goroutine.
func acceptClusterCommand(s *Store, request ClusterCommandRequest) ClusterCommandResponse {
	cmd := request.Command
	if cmd == nil {
		entry, ok := s.State.Journal[request.OperationID]
		if !ok || entry.Command == nil || !hostLocalClusterCommand(entry.Command.Kind) {
			return ClusterCommandResponse{Err: ErrClusterCommandNotFound}
		}
		return ClusterCommandResponse{Operation: clusterOperation(request.OperationID, entry)}
	}
	if !hostLocalClusterCommand(cmd.Kind) || !validHostLocalClusterCommand(s, *cmd) {
		return ClusterCommandResponse{Err: ErrClusterCommandInvalid}
	}
	if old, ok := s.State.Journal[cmd.OperationID]; ok {
		if !commandsEqualForReplay(old.Command, cmd) {
			return ClusterCommandResponse{Err: ErrClusterCommandConflict}
		}
		return ClusterCommandResponse{Operation: clusterOperation(cmd.OperationID, old), Replayed: true}
	}
	if err := applyResponseWithPeer(s, protocol.ReportResponse{Commands: []protocol.Command{*cmd}}, true); err != nil {
		return ClusterCommandResponse{Err: persistenceError{err}}
	}
	return ClusterCommandResponse{Operation: clusterOperation(cmd.OperationID, s.State.Journal[cmd.OperationID])}
}

func hostLocalClusterCommand(kind string) bool {
	hostLocalKindsMu.RLock()
	_, ok := hostLocalKinds[kind]
	hostLocalKindsMu.RUnlock()
	return ok
}

func validHostLocalClusterCommand(s *Store, cmd protocol.Command) bool {
	hostLocalKindsMu.RLock()
	validate := hostLocalKinds[cmd.Kind]
	hostLocalKindsMu.RUnlock()
	if validate == nil {
		return false
	}
	return validate(s, cmd)
}

func clusterOperation(id string, entry JournalEntry) ClusterOperation {
	return ClusterOperation{OperationID: id, Kind: entry.Command.Kind, Status: entry.Status, Error: entry.Error}
}

func journalOperationsFromStore(s *Store) []JournalOperation {
	out := make([]JournalOperation, 0, len(s.State.Journal))
	for id, entry := range s.State.Journal {
		if entry.Command == nil {
			continue
		}
		out = append(out, JournalOperation{
			OperationID: id,
			HostID:      s.State.HostID,
			Kind:        entry.Command.Kind,
			Status:      entry.Status,
			Error:       entry.Error,
			RequestedAt: entry.RequestedAt,
			ObservedAt:  entry.ObservedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].RequestedAt.Equal(out[j].RequestedAt) {
			return out[i].RequestedAt.After(out[j].RequestedAt)
		}
		return out[i].OperationID > out[j].OperationID
	})
	return out
}

// ListJournal returns this host's journal operations, safely synchronized with Run if active.
func ListJournal(ctx context.Context, s *Store) ([]JournalOperation, error) {
	var out []JournalOperation
	err := RunOnStore(ctx, s, func(st *Store) {
		out = journalOperationsFromStore(st)
	})
	return out, err
}

// GetJournal returns one journal operation on this host, regardless of kind.
func GetJournal(ctx context.Context, s *Store, operationID string) (JournalOperation, bool, error) {
	op, _, found, err := GetJournalCommand(ctx, s, operationID)
	return op, found, err
}

// GetJournalCommand returns one journal operation and a cloned copy of its recorded command.
// The command clone must never be serialized verbatim to public read responses.
func GetJournalCommand(ctx context.Context, s *Store, operationID string) (JournalOperation, *protocol.Command, bool, error) {
	var out JournalOperation
	var cmdCopy *protocol.Command
	var found bool
	err := RunOnStore(ctx, s, func(st *Store) {
		entry, ok := st.State.Journal[operationID]
		if !ok || entry.Command == nil {
			return
		}
		found = true
		out = JournalOperation{
			OperationID: operationID,
			HostID:      st.State.HostID,
			Kind:        entry.Command.Kind,
			Status:      entry.Status,
			Error:       entry.Error,
			RequestedAt: entry.RequestedAt,
			ObservedAt:  entry.ObservedAt,
		}
		if raw, merr := json.Marshal(entry.Command); merr == nil {
			var cloned protocol.Command
			if json.Unmarshal(raw, &cloned) == nil {
				cmdCopy = &cloned
			}
		}
	})
	return out, cmdCopy, found, err
}

// OwnPeerOrigin is the peer origin this host reports to the Controller, so a host-local
// join advertises the same address a Controller-driven one would.
func OwnPeerOrigin() (string, error) {
	origin, err := ownPeerOrigin()
	if err != nil {
		return "", err
	}
	return origin.String(), nil
}
