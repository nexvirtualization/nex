// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/nexvirtualization/nex/internal/vmhost"
)

// discardForeignBondAuthority removes what only the cluster this host is leaving can use: its
// child outcomes, which every later bond read refuses once the cluster ID differs, and the
// retained joins it admitted, which would refuse every later join and master change. The
// retained bonds themselves travel in the transition, so nothing here is their only copy. It
// runs before the cluster ID changes and keeps whatever already names the new cluster, so a
// rehome retried after a crash repeats it.
func discardForeignBondAuthority(s *Store, clusterID string) error {
	clusterBondOutcomeMu.Lock()
	var outcomes struct {
		ClusterID string `json:"cluster_id"`
	}
	path := filepath.Join(s.dir, "cluster/bond-outcomes.json")
	b, err := os.ReadFile(path)
	if err == nil && (json.Unmarshal(b, &outcomes) != nil || outcomes.ClusterID != clusterID) {
		err = os.Remove(path)
	}
	clusterBondOutcomeMu.Unlock()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("the previous cluster's bond outcomes could not be removed")
	}
	bondJoinMu.Lock()
	defer bondJoinMu.Unlock()
	joins, err := readBondJoinAdmissions(s)
	if err == nil && !slices.ContainsFunc(joins, func(a bondJoinAdmission) bool { return a.DestinationClusterID != clusterID }) {
		return nil
	}
	if err = os.Remove(filepath.Join(s.dir, "network/bond-join-admissions.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("the previous cluster's retained bond joins could not be removed")
	}
	return nil
}

func ejectedSourceCluster(s *Store, state clusterPeerState, transfer *clusterTransferRecord) string {
	if state.Membership.ClusterID != "" {
		return state.Membership.ClusterID
	}
	if transfer.Notice != nil && transfer.Notice.ClusterID != "" {
		return transfer.Notice.ClusterID
	}
	return s.State.ClusterID
}

// The source replica remains intact until this authenticated eject transition is durable.
func preserveEjectedBondAuthority(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, transfer *clusterTransferRecord) error {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	if transfer == nil || transfer.Role != "ejected" || transfer.OperationID == "" || transfer.NewClusterID == "" || state.Transfer == nil || state.Transfer.OperationID != transfer.OperationID || state.Transfer.NewClusterID != transfer.NewClusterID || state.Transfer.Role != "ejected" {
		return errors.New("ejected bond transition is unavailable")
	}
	oldCluster := ejectedSourceCluster(s, state, transfer)
	replica, err := loadClusterReplica(s)
	if err != nil {
		return err
	}
	if replica == nil {
		complete, err := engine.EjectedBondRehomeComplete(oldCluster, transfer.NewClusterID, s.State.HostID, transfer.OperationID)
		if err != nil {
			return err
		}
		if complete {
			return nil
		}
		outcomes, err := engine.LocalBondOutcomes()
		if err != nil {
			return err
		}
		created, removed := map[string]uint64{}, map[string]uint64{}
		for _, outcome := range outcomes {
			if outcome.ClusterID != oldCluster || outcome.HostID != s.State.HostID {
				continue
			}
			if outcome.Status == "pending" || outcome.Status == "needs_attention" {
				return errors.New("retained bond has unresolved local work")
			}
			if outcome.Status == "succeeded" && (outcome.Action == "create" || outcome.Action == "update") {
				created[outcome.BondID] = max(created[outcome.BondID], outcome.Generation)
			}
			if outcome.Status == "succeeded" && outcome.Action == "remove" {
				removed[outcome.BondID] = max(removed[outcome.BondID], outcome.Generation)
			}
		}
		for id, generation := range created {
			if removed[id] < generation {
				return errors.New("retained bond requires the authenticated source replica")
			}
		}
		return engine.AdoptEjectedLocalBonds(ctx, oldCluster, transfer.NewClusterID, s.State.HostID, transfer.OperationID, nil)
	}
	r := replica.Replica
	if !replica.Verified || r.ClusterID != state.Membership.ClusterID || r.MemberHostID != s.State.HostID || r.MasterHostID != state.Membership.MasterHostID || r.Valid() != nil || verifyClusterAuthorityReplica(state.CAPEM, r) != nil {
		return errors.New("retained bond source replica is not authenticated")
	}
	return engine.AdoptEjectedLocalBonds(ctx, r.ClusterID, transfer.NewClusterID, s.State.HostID, transfer.OperationID, r.Bonds)
}
