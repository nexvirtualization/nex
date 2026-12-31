// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// appsNetworkPolicyStatus asks a member for its update status, which proves it answers as itself.
var appsNetworkPolicyStatus = func(ctx context.Context, s *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
	return (liveClusterUpdatePeers{s}).Status(ctx, m)
}

// Keep every installed boot slot on at least state_format 8 before saving network policy.
var reserveLocalAppNetworkPolicy = func(ctx context.Context) error {
	updater, ok := currentImageUpdater().(interface {
		PrepareAppNetworkPolicy(context.Context) error
	})
	if !ok {
		return nil
	}
	return updater.PrepareAppNetworkPolicy(ctx)
}

func appsMemberReachable(ctx context.Context, s *Store, m protocol.ClusterMember) bool {
	status, err := appsNetworkPolicyStatus(ctx, s, m)
	return err == nil && status.HostID == m.HostID
}

func appsHasNetworkPolicy(apps *protocol.ClusterApps) bool {
	if apps == nil {
		return false
	}
	policy := func(app protocol.Application) bool { return app.Settings.HasNetworkPolicy() }
	return slices.ContainsFunc(apps.Applications, policy) || slices.ContainsFunc(apps.Removals, func(removal protocol.AppRemoval) bool { return policy(removal.Application) })
}

func appsNetworkPolicyChanged(settings, previous protocol.AppSettings) bool {
	return settings.HasNetworkPolicy() && (settings.PrimaryNetwork != previous.PrimaryNetwork || !sameAppsJSON(settings.PublishPorts, previous.PublishPorts))
}
