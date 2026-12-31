// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const clusterBondStorageAuthorityPeerPath = "/api/v1/cluster/bond-storage-authority"
const bondStorageAuthorityLimit = 2 << 20

type bondStorageBackupAuthority struct {
	ClusterID            string                      `json:"cluster_id"`
	MasterHostID         string                      `json:"master_host_id"`
	MembershipGeneration uint64                      `json:"membership_generation"`
	Repositories         []protocol.BackupRepository `json:"repositories"`
	Digest               string                      `json:"digest"`
}

func bondStorageBackupDigest(authority bondStorageBackupAuthority) (string, error) {
	authority.Digest = ""
	data, err := json.Marshal(authority)
	if err != nil || len(data) > bondStorageAuthorityLimit {
		return "", errors.New("backup authority is too large")
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func readBondStorageBackupAuthorityOnMaster(ctx context.Context, s *Store, recovery bool) (bondStorageBackupAuthority, error) {
	var out bondStorageBackupAuthority
	if err := lockClusterBackupAuthority(ctx); err != nil {
		return out, err
	}
	defer clusterBackupAuthorityMu.Unlock()
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID || requireClusterAuthorityWritable(s) != nil {
		return out, errors.New("current backup master authority is unavailable")
	}
	state, err := loadClusterBackupRepositories(s)
	if err != nil || len(state.Repositories) > protocol.ClusterBackupMaxRepositories {
		return out, errors.New("backup repository authority is unavailable")
	}
	if !recovery {
		runs, err := listClusterBackupRuns(s)
		if err != nil {
			return out, errors.New("backup run authority is unavailable")
		}
		for _, run := range runs {
			if run.Status == "pending" || run.Status == "needs_attention" {
				return out, errors.New("backup run authority is unsettled")
			}
		}
		receipts, err := listClusterBackupMetadataReceipts(s)
		if err != nil {
			return out, errors.New("backup metadata authority is unavailable")
		}
		for _, receipt := range receipts {
			if receipt.Status == "pending" || receipt.Status == "needs_attention" {
				return out, errors.New("backup metadata authority is unsettled")
			}
		}
	}
	out = bondStorageBackupAuthority{ClusterID: membership.ClusterID, MasterHostID: membership.MasterHostID, MembershipGeneration: membership.Generation, Repositories: make([]protocol.BackupRepository, 0, len(state.Repositories))}
	for id, repo := range state.Repositories {
		if id != repo.ID || repo.ClusterID != membership.ClusterID || repo.Valid() != nil {
			return bondStorageBackupAuthority{}, errors.New("backup repository authority is invalid")
		}
		// Native mount paths and probe observations belong to each host.
		repo.MountPath = ""
		repo.Health = protocol.BackupRepositoryHealth{}
		repo.Access = protocol.StorageAccess{}
		repo.MemberAccess = nil
		repo.LastHealthTransition = nil
		out.Repositories = append(out.Repositories, repo)
	}
	sort.Slice(out.Repositories, func(i, j int) bool { return out.Repositories[i].ID < out.Repositories[j].ID })
	out.Digest, err = bondStorageBackupDigest(out)
	return out, err
}

// BondStorageAuthorityPeerHandler exposes only the current master's bounded
// repository authority to authenticated ready cluster members.
func BondStorageAuthorityPeerHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		member, err := AuthenticateClusterPeer(s, r)
		if err != nil || member.HostID == s.State.HostID {
			http.Error(w, "cluster member rejected", http.StatusUnauthorized)
			return
		}
		authority, err := readBondStorageBackupAuthorityOnMaster(r.Context(), s, r.URL.Query().Get("recovery") == "1")
		if err != nil {
			http.Error(w, "backup authority unavailable", http.StatusConflict)
			return
		}
		if member.Generation != authority.MembershipGeneration {
			http.Error(w, "cluster member generation changed", http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(authority)
	})
}

func currentBondStorageBackupAuthority(ctx context.Context, s *Store, membership protocol.ClusterMembership) (bondStorageBackupAuthority, error) {
	return readBondStorageBackupAuthority(ctx, s, membership, false)
}

func readBondStorageBackupAuthority(ctx context.Context, s *Store, membership protocol.ClusterMembership, recovery bool) (bondStorageBackupAuthority, error) {
	if membership.MasterHostID == s.State.HostID {
		out, err := readBondStorageBackupAuthorityOnMaster(ctx, s, recovery)
		if err != nil || out.ClusterID != membership.ClusterID || out.MasterHostID != membership.MasterHostID || out.MembershipGeneration != membership.Generation {
			return bondStorageBackupAuthority{}, errors.New("backup master authority changed")
		}
		return out, nil
	}
	var out bondStorageBackupAuthority
	master, err := ClusterMasterURL(s)
	if err != nil {
		return out, err
	}
	client, err := ClusterPeerClient(s, master)
	if err != nil {
		return out, err
	}
	defer client.CloseIdleConnections()
	endpoint := strings.TrimRight(master, "/") + clusterBondStorageAuthorityPeerPath
	if recovery {
		endpoint += "?recovery=1"
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return out, err
	}
	response, err := client.Do(request)
	if err != nil {
		return out, errors.New("current backup master is unreachable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return out, errors.New("current backup authority was refused")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, bondStorageAuthorityLimit+1))
	if err != nil || len(data) > bondStorageAuthorityLimit {
		return out, errors.New("backup authority response is too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if decoder.Decode(&out) != nil || decoder.Decode(new(any)) != io.EOF || out.Repositories == nil || len(out.Repositories) > protocol.ClusterBackupMaxRepositories {
		return bondStorageBackupAuthority{}, errors.New("backup authority response is invalid")
	}
	digest, err := bondStorageBackupDigest(out)
	if err != nil || out.Digest != digest || out.ClusterID != membership.ClusterID || out.MasterHostID != membership.MasterHostID || out.MembershipGeneration != membership.Generation {
		return bondStorageBackupAuthority{}, errors.New("backup authority identity or digest changed")
	}
	seen := map[string]bool{}
	for _, repo := range out.Repositories {
		if repo.ID == "" || seen[repo.ID] || repo.ClusterID != membership.ClusterID || repo.MountPath != "" || repo.Valid() != nil {
			return bondStorageBackupAuthority{}, errors.New("backup authority repository is invalid")
		}
		seen[repo.ID] = true
	}
	current, err := Membership(s)
	if err != nil || current.ClusterID != membership.ClusterID || current.MasterHostID != membership.MasterHostID || current.Generation != membership.Generation {
		return bondStorageBackupAuthority{}, errors.New("membership changed during backup authority lookup")
	}
	return out, nil
}
