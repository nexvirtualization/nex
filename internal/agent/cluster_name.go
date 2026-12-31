// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func defaultClusterName(hostname string) string {
	for len(hostname) > 200-len(" cluster") {
		_, size := utf8.DecodeLastRuneInString(hostname)
		hostname = hostname[:len(hostname)-size]
	}
	return strings.TrimSpace(hostname) + " cluster"
}

// ClusterName reads the master-owned name, including a member's verified authority replica.
func ClusterName(s *Store) string {
	if membership, err := Membership(s); err == nil {
		if name := maintenanceMembershipFor(s, membership).Name; name != "" {
			return name
		}
	}
	return s.State.ClusterName
}

func ExecuteClusterRename(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if cmd.Kind != "cluster-rename" || cmd.ClusterRename == nil || !protocol.ValidSnapshotOperationID(cmd.OperationID) {
		result.Error = "invalid cluster rename command"
		return result
	}
	v := *cmd.ClusterRename
	if err := v.Valid(); err != nil {
		result.Error = err.Error()
		return result
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	if err == nil && (state.Membership.Valid() != nil || state.Membership.ClusterID != v.ClusterID || state.Membership.MasterHostID != s.State.HostID) {
		err = errors.New("only the cluster master may rename this cluster")
	}
	if err == nil {
		err = clusterAuthorityWritable(state)
	}
	if err == nil {
		if previous, ok := state.Membership.Renames[cmd.OperationID]; ok {
			if previous != v {
				err = errors.New("cluster rename operation ID was already used for a different request")
			}
		} else {
			name := state.Membership.Name
			if name == "" {
				name = s.State.ClusterName
			}
			if name != v.ExpectedName {
				err = errors.New("cluster name changed; refresh the cluster and try again")
			} else {
				if !slices.Contains(state.Membership.BackupNames, name) {
					state.Membership.BackupNames = append(state.Membership.BackupNames, name)
				}
				state.Membership.Name = v.Name
				if state.Membership.Renames == nil {
					state.Membership.Renames = map[string]protocol.ClusterRenameRequest{}
				}
				state.Membership.Renames[cmd.OperationID] = v
				// A name change does not invalidate in-flight membership generations.
				if err = saveClusterPeer(s, state); err != nil {
					result.Status = "needs_attention"
				}
			}
		}
	}
	clusterPeerMu.Unlock()
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Status = "succeeded"
	_ = PushClusterAuthorityReplicas(ctx, s, clusterMaintenanceReplicaPushTimeout)
	return result
}
