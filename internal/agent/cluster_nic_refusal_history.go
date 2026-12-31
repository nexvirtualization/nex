// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func encodeNICRefusalHistory(raw json.RawMessage) (json.RawMessage, error) {
	refusals, err := decodeNICRefusals(raw)
	if err != nil || len(refusals) == 0 {
		return nil, err
	}
	// The caller supplies encodeNICRefusals' canonical, key-ordered JSON.
	return json.Marshal(protocol.ClusterNICRefusalHistory{Version: protocol.ClusterNICRefusalHistoryVersion, SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Count: len(refusals)})
}

// Use the caller's captured/prospective receipts, not a second unlocked VM-state read.
// The caller may already hold clusterVMMu and clusterPeerMu.
func encodeClusterBackupAuthorityFromStoreWithNICRefusals(s *Store, raw json.RawMessage, emit func([]byte) error) (*protocol.ClusterBackupManifest, error) {
	refusals, err := decodeNICRefusals(raw)
	if err != nil {
		return nil, err
	}
	e := &clusterBackupEncoder{whole: sha256.New(), emit: emit}
	nonempty, err := walkClusterBackupAuthorityRecordsWithNICRefusals(s, refusals, e.add)
	if err != nil || !nonempty {
		return nil, err
	}
	return e.finish()
}

func decodeNICRefusalHistory(raw json.RawMessage) (*protocol.ClusterNICRefusalHistory, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var binding protocol.ClusterNICRefusalHistory
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if decoder.Decode(&binding) != nil || binding.Valid() != nil {
		return nil, errors.New("replicated NIC refusal history binding is invalid")
	}
	return &binding, nil
}

// These helpers take no locks. A replica receiver holds its existing blob lock through
// this check and root installation; adoption callers hold clusterVMMu through persistence.
func loadClusterNICRefusalAuthority(s *Store, replica protocol.ClusterAuthorityReplica) (map[string]clusterNICRefusal, error) {
	binding, err := decodeNICRefusalHistory(replica.NICRefusals)
	if err != nil {
		return nil, err
	}
	refusals := map[string]clusterNICRefusal{}
	manifest := replica.BackupManifest
	if binding != nil && (manifest == nil || manifest.NICRefusals != binding.Count || manifest.NICRefusalHistoryVersion != binding.Version) ||
		binding == nil && manifest != nil && manifest.NICRefusals != 0 {
		return nil, errors.New("replicated NIC refusal history is incomplete")
	}
	if manifest != nil {
		if err := walkClusterBackupAuthorityPages(s, manifest, func(page *protocol.ClusterBackupAuthority) error {
			for _, receipt := range page.NICRefusals {
				refusals[receipt.OperationID] = receipt
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	for _, receipt := range refusals {
		if receipt.Request.ClusterID != replica.ClusterID {
			return nil, errors.New("replicated NIC refusal belongs to another cluster")
		}
	}
	if binding != nil {
		raw, err := encodeNICRefusals(refusals)
		if err != nil || len(refusals) != binding.Count || fmt.Sprintf("%x", sha256.Sum256(raw)) != binding.SHA256 {
			return nil, errors.New("replicated NIC refusal history does not match its binding")
		}
	}
	return refusals, nil
}

func validateClusterNICRefusalAuthority(s *Store, replica protocol.ClusterAuthorityReplica) error {
	_, err := loadClusterNICRefusalAuthority(s, replica)
	return err
}

func mergeNICRefusalAuthority(s *Store, state *clusterVMState, replica protocol.ClusterAuthorityReplica) error {
	incoming, err := loadClusterNICRefusalAuthority(s, replica)
	if err != nil {
		return err
	}
	return mergeNICRefusalReceipts(state, incoming)
}

// Capture/freezing already pins the local map. Compare its compact binding without
// walking history again; the replica acceptance/adoption gates verify the pages.
func clusterNICRefusalAuthorityMatches(_ *Store, refusals map[string]clusterNICRefusal, replica protocol.ClusterAuthorityReplica) (bool, error) {
	refusals = nicRefusalsForCluster(refusals, replica.ClusterID)
	raw, err := encodeNICRefusals(refusals)
	if err != nil {
		return false, err
	}
	binding, err := decodeNICRefusalHistory(replica.NICRefusals)
	if err != nil {
		return false, err
	}
	if binding == nil {
		return len(raw) == 0 && (replica.BackupManifest == nil || replica.BackupManifest.NICRefusals == 0), nil
	}
	return binding.Count == len(refusals) && binding.SHA256 == fmt.Sprintf("%x", sha256.Sum256(raw)) && replica.BackupManifest != nil &&
		replica.BackupManifest.NICRefusals == binding.Count && replica.BackupManifest.NICRefusalHistoryVersion == binding.Version, nil
}
