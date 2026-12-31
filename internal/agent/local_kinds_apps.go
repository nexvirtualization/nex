// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"errors"
	"fmt"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func init() {
	for _, kind := range protocol.AppsCommandKinds {
		RegisterHostLocalKind(kind, validateHostLocalAppsCommand)
	}
	RegisterHostLocalKind(protocol.BackupKindAppBackupNow, validateHostLocalAppBackupCommand)
	RegisterHostLocalKind(protocol.BackupKindAppRestoreReplace, validateHostLocalAppRestoreCommand)
	RegisterHostLocalKind(protocol.BackupKindAppRestoreRecreate, validateHostLocalAppRestoreCommand)
}

func validateHostLocalAppsCommand(s *Store, cmd protocol.Command) bool {
	if s == nil || cmd.Apps == nil || !protocol.ValidSnapshotOperationID(cmd.OperationID) {
		return false
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID || membership.ClusterID == "" {
		return false
	}
	v := *cmd.Apps
	if v.ClusterID != membership.ClusterID {
		return false
	}
	if cmd.Kind == protocol.AppInstallKind {
		exact := v.Source.Kind == protocol.AppSourceCatalogueExact
		if exact != (v.CatalogueDigest != "") {
			return false
		}
		if exact {
			v.Source.Kind = protocol.AppSourceCatalogue
		}
	}
	return v.Valid(cmd.Kind) == nil
}

func validateHostLocalAppBackupCommand(s *Store, cmd protocol.Command) bool {
	if s == nil || cmd.AppBackup == nil || cmd.VM != nil || cmd.Backup != nil || !protocol.ValidSnapshotOperationID(cmd.OperationID) {
		return false
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return false
	}
	return cmd.AppBackup.Valid() == nil
}

func validateHostLocalAppRestoreCommand(s *Store, cmd protocol.Command) bool {
	if s == nil || !protocol.ValidSnapshotOperationID(cmd.OperationID) || !appRestoreCommandValid(cmd) {
		return false
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return false
	}
	return true
}

// ClusterAppsReport returns the cluster master's live applications report.
func ClusterAppsReport(s *Store) (*protocol.AppsReport, error) {
	if s == nil {
		return nil, errors.New("agent store unavailable")
	}
	membership, err := Membership(s)
	if err != nil {
		return nil, err
	}
	if membership.MasterHostID != s.State.HostID {
		return nil, errors.New("only the cluster master reports cluster applications")
	}
	return appsForController(appsReportFor(s, membership)), nil
}

// ClusterAppCopyHost resolves which active cluster member currently runs the named
// Swarm task of appID, based on the cluster master's live applications observation.
func ClusterAppCopyHost(s *Store, appID, task string) (string, error) {
	if s == nil {
		return "", errors.New("agent store unavailable")
	}
	membership, err := Membership(s)
	if err != nil {
		return "", err
	}
	if membership.MasterHostID != s.State.HostID {
		return "", errors.New("only the cluster master handles this request")
	}
	if membership.Apps == nil {
		return "", ErrClusterCommandNotFound
	}
	if _, ok := membership.Apps.Application(appID); !ok {
		return "", ErrClusterCommandNotFound
	}
	seen := appsPrevious()
	if seen.ClusterID != membership.ClusterID || !seen.Observed {
		return "", fmt.Errorf("%w: Nex Core has not seen what this application runs yet; try again in a minute", ErrClusterCommandConflict)
	}
	copies := seen.Apps[appID].Copies
	idx := slices.IndexFunc(copies, func(c protocol.AppCopy) bool { return c.Task == task })
	if idx < 0 {
		return "", fmt.Errorf("%w: that container is not running now; refresh and choose another", ErrClusterCommandConflict)
	}
	hostID := copies[idx].HostID
	member, ok := clusterMemberByID(membership, hostID)
	if !ok || member.Status == "ejected" {
		return "", fmt.Errorf("%w: the host running that container is not in this cluster", ErrClusterCommandConflict)
	}
	return hostID, nil
}
