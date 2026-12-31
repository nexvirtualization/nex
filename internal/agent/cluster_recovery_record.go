// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// The peer route of the recovery record steps (protocol.RecoveryRecordStep). The cluster
// master asks the host a local or ZFS repository is attached to to write or read its record and to
// check a recorded VM's files there; a member asks the master whether another host still reports a
// repository ID it is importing, or to drop a waiting VM from a record. Each step's work lives with the code that owns it: the writer,
// the reader and the claim check in cluster_storage_recovery_file.go, the files check in
// cluster_recovery.go.

const clusterRecoveryRecordPath = "/api/v1/cluster/recovery-record"

var (
	// errRecoveryStepNotOwned is a step for a repository this host does not hold, or one that
	// keeps no recovery record here.
	errRecoveryStepNotOwned = errors.New("this host keeps no recovery record for this storage")
	// errRecoveryStepChanged is a step built against another generation or identity of the
	// repository than this host's registration.
	errRecoveryStepChanged = errors.New("the repository on this host has changed; read it again")
	// errRecoveryStepInvalid is a step whose content, such as the record it carries, breaks the
	// schema.
	errRecoveryStepInvalid = errors.New("invalid recovery record step")
)

func serveClusterRecoveryRecord(s *Store, w http.ResponseWriter, r *http.Request) {
	member, err := authenticateClusterMember(s, r)
	if err != nil {
		http.Error(w, "recovery record peer rejected", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, protocol.RecoveryRecordStepLimit))
	var step protocol.RecoveryRecordStep
	if err := decoder.Decode(&step); err != nil || step.Valid() != nil || step.ClusterID != s.State.ClusterID {
		http.Error(w, "invalid recovery record step", http.StatusBadRequest)
		return
	}
	membership, err := Membership(s)
	if err != nil {
		http.Error(w, "cluster membership is unavailable", http.StatusServiceUnavailable)
		return
	}
	if step.Step == protocol.RecoveryClaimCheck || step.Step == protocol.RecoveryVMDiscard {
		if membership.MasterHostID != s.State.HostID {
			http.Error(w, "only the cluster master answers this step", http.StatusForbidden)
			return
		}
	} else if membership.MasterHostID != member.HostID {
		http.Error(w, "only the cluster master keeps recovery records", http.StatusForbidden)
		return
	}
	var reply any
	switch step.Step {
	case protocol.RecoveryRecordWrite:
		reply, err = recoveryRecordWrite(r.Context(), s, step)
	case protocol.RecoveryRecordRead:
		reply, err = readOwnedRecoveryRecord(r.Context(), s, step)
	case protocol.RecoveryFilesCheck:
		reply, err = recoveryFilesCheck(r.Context(), s, step)
	case protocol.RecoveryClaimCheck:
		reply, err = clusterRecoveryClaim(r.Context(), s, member.HostID, step.StorageID, *step.Identity)
	case protocol.RecoveryVMDiscard:
		if err := discardWaitingVM(r.Context(), s, step.StorageID, member.HostID, step.Generation, step.VMID); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		reply = struct{}{}
	}
	switch {
	case errors.Is(err, errRecoveryStepInvalid):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, errRecoveryStepNotOwned):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, errRecoveryStepChanged), errors.Is(err, vmhost.ErrFileRecoveryChanged):
		http.Error(w, err.Error(), http.StatusConflict)
	case err != nil:
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	}
}
