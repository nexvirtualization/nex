// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"errors"
	"os"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// EnsureLocalHostIdentity promotes a never-enrolled host's pending identity into a durable
// HostID (and ClusterID/ClusterName) without requiring Controller enrollment.
func EnsureLocalHostIdentity(s *Store, clusterName string) error {
	if s == nil {
		return errors.New("agent store unavailable")
	}
	hostname, _ := os.Hostname()
	next := copyState(s.State)
	changed := false
	if next.HostID == "" {
		next.HostID = cmp.Or(next.PendingHostID, newUUID())
		next.PendingHostID = ""
		changed = true
	}
	if next.ClusterID == "" {
		next.ClusterID = newUUID()
		changed = true
	}
	trimmed := strings.TrimSpace(clusterName)
	if trimmed != "" {
		if len(trimmed) > 120 {
			return errors.New("cluster name must be 120 characters or fewer")
		}
		if next.ClusterName != trimmed {
			next.ClusterName = trimmed
			changed = true
		}
	} else if next.ClusterName == "" {
		next.ClusterName = defaultClusterName(hostname)
		changed = true
	}
	if changed {
		if err := saveEnrollmentAttempt(s, next); err != nil {
			return err
		}
	}
	return nil
}

// InitializeStandaloneCluster turns a bare, never-enrolled host into the master of a new
// Controller-free cluster, generating its durable host identity, cluster CA and membership.
// Calling it again on an already-initialized single-host master is idempotent.
func InitializeStandaloneCluster(s *Store, clusterName string) (protocol.ClusterMembership, error) {
	if s == nil {
		return protocol.ClusterMembership{}, errors.New("agent store unavailable")
	}
	if s.State.HostID != "" {
		if m, err := Membership(s); err == nil && m.MasterHostID != "" {
			if m.MasterHostID != s.State.HostID {
				return protocol.ClusterMembership{}, errors.New("this host is already a member of a cluster")
			}
			return m, nil
		}
	}
	if err := EnsureLocalHostIdentity(s, clusterName); err != nil {
		return protocol.ClusterMembership{}, err
	}
	if err := EnsureClusterMembership(s); err != nil {
		return protocol.ClusterMembership{}, err
	}
	return Membership(s)
}

// PrepareUnenrolledJoin ensures a fresh host has a durable HostID so it can redeem a
// cluster join invitation without first enrolling to a Controller.
func PrepareUnenrolledJoin(s *Store) error {
	if s == nil {
		return errors.New("agent store unavailable")
	}
	if s.State.HostID != "" {
		return nil
	}
	return EnsureLocalHostIdentity(s, "")
}
