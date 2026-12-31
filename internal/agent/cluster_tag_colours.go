// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// ExecuteClusterTagColour sets or clears one tag's colour in the master's membership
// (cluster/peer.json), which the authority replica carries to members.
func ExecuteClusterTagColour(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if cmd.Kind != "cluster-tag-colour" || cmd.ClusterTagColour == nil || !protocol.ValidSnapshotOperationID(cmd.OperationID) {
		result.Error = "invalid tag colour command"
		return result
	}
	v := *cmd.ClusterTagColour
	if err := v.Valid(); err != nil {
		result.Error = err.Error()
		return result
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	if err == nil && (state.Membership.Valid() != nil || state.Membership.ClusterID != v.ClusterID || state.Membership.MasterHostID != s.State.HostID) {
		err = errors.New("only the cluster master may colour this cluster's tags")
	}
	if err == nil {
		err = clusterAuthorityWritable(state)
	}
	current, exists := state.Membership.TagColours[v.Tag]
	if err == nil && v.Colour != "" && !exists && len(state.Membership.TagColours) >= protocol.ClusterTagColoursMax {
		err = fmt.Errorf("this cluster has %d tag colours; clear one first", protocol.ClusterTagColoursMax)
	}
	// Setting the colour a tag already has, or clearing one it lacks, is a retry that took effect.
	if err == nil && current != v.Colour {
		if v.Colour == "" {
			delete(state.Membership.TagColours, v.Tag)
		} else {
			if state.Membership.TagColours == nil {
				state.Membership.TagColours = map[string]string{}
			}
			state.Membership.TagColours[v.Tag] = v.Colour
		}
		// Like a rename, a colour does not invalidate in-flight membership generations.
		if err = saveClusterPeer(s, state); err != nil {
			result.Status = "needs_attention"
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
