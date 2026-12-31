// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("GET /api/local/v1/storage/credentials", s.auth(s.listStorageCredentials))
		m.HandleFunc("POST /api/local/v1/storage/credentials", s.auth(s.deliverStorageCredential))
		m.HandleFunc("POST /api/local/v1/storage/credentials/{receipt}/retire", s.auth(s.retireStorageCredential))
	})
	registerPeerProxyRoutes(func(s *Service, m *http.ServeMux) {
		handlePeerProxy(m, http.MethodGet, "/storage/credentials", s.peerListStorageCredentials)
		handlePeerProxy(m, http.MethodPost, "/storage/credentials", s.peerDeliverStorageCredential)
	})
}

type backupCredentialRepositoryAPI struct {
	Name       string                     `json:"name"`
	SMBSource  *protocol.SMBStorageSource `json:"smb_source,omitempty"`
	S3Source   *protocol.BackupS3Source   `json:"s3_source,omitempty"`
	SFTPSource *protocol.BackupSFTPSource `json:"sftp_source,omitempty"`
}

type storageCredentialAPIRequest struct {
	RequestID             string                         `json:"request_id"`
	RegistrationRequestID string                         `json:"registration_request_id,omitempty"`
	ClusterID             string                         `json:"cluster_id"`
	HostID                string                         `json:"host_id"`
	RepositoryID          string                         `json:"repository_id,omitempty"`
	Credentials           protocol.StorageCredentials    `json:"credentials"`
	Repository            *backupCredentialRepositoryAPI `json:"repository,omitempty"`
}

func validateStorageCredentialDelivery(v storageCredentialAPIRequest, clusterID string) (backup bool, status int, msg string) {
	backup = strings.HasPrefix(v.RegistrationRequestID, "backup-credential:")
	c := v.Credentials
	if !validRequestID(v.RequestID) || v.ClusterID == "" || v.ClusterID != clusterID || v.HostID == "" ||
		(v.RepositoryID == "" && v.RegistrationRequestID == "") ||
		len(v.RepositoryID) > 128 || len(v.RegistrationRequestID) > 128 ||
		len(c.Username) > 4096 || len(c.Secret) > 65536 || len(c.SSHPrivateKey) > 65536 || len(c.Domain) > 253 ||
		strings.ContainsAny(c.Username+c.Secret+c.Domain+c.SSHPrivateKey+c.SSHKnownHosts, "\x00") ||
		strings.ContainsAny(c.Username+c.Secret+c.Domain, "\r\n") {
		return backup, http.StatusBadRequest, "valid request, cluster, host and bounded credential required"
	}
	if backup {
		parts := strings.Split(v.RegistrationRequestID, ":")
		if len(parts) != 3 || !protocol.ValidSnapshotOperationID(parts[2]) || !protocol.ValidSnapshotOperationID(v.RequestID) || !protocol.ValidSnapshotOperationID(v.RepositoryID) ||
			protocol.ValidateBackupCredential(parts[1], c) != nil {
			return backup, http.StatusBadRequest, "valid scoped backup credential required"
		}
		if parts[1] == protocol.BackupRepoKindGDrive {
			return backup, http.StatusBadRequest, "Google Drive is connected by signing in, not with a stored credential."
		}
		if v.Repository == nil || (protocol.BackupRepository{
			ID:         v.RepositoryID,
			ClusterID:  v.ClusterID,
			Name:       strings.TrimSpace(v.Repository.Name),
			Kind:       parts[1],
			SMBSource:  v.Repository.SMBSource,
			S3Source:   v.Repository.S3Source,
			SFTPSource: v.Repository.SFTPSource,
		}).Valid() != nil {
			return backup, http.StatusBadRequest, "valid backup repository destination required before credential delivery"
		}
		return true, 0, ""
	}
	if v.Repository != nil || len(c.Secret) == 0 || !protocol.ValidSMBDomain(c.Domain) ||
		strings.Contains(c.Username, "=") || c.SSHPrivateKey != "" || c.SSHKnownHosts != "" {
		return false, http.StatusBadRequest, "valid request, cluster, host and bounded credential required"
	}
	return false, 0, ""
}

func (s *Service) listStorageCredentials(w http.ResponseWriter, r *http.Request) {
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	q := r.URL.Query()
	for k := range q {
		if k != "cluster_id" && k != "host_id" {
			fail(w, http.StatusBadRequest, "unknown query parameter")
			return
		}
	}
	if cid := q.Get("cluster_id"); cid != "" && cid != a.store.State.ClusterID {
		fail(w, http.StatusConflict, "cluster_id is not this host's cluster")
		return
	}
	hostID := q.Get("host_id")
	if hostID == "" || hostID == a.store.State.HostID {
		receipts, err := agent.ListLocalStorageCredentials(r.Context(), a.store)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		reply(w, http.StatusOK, receipts)
		return
	}
	membership, err := agent.Membership(a.store)
	if err != nil || membership.MasterHostID != a.store.State.HostID {
		fail(w, http.StatusConflict, "only the cluster master can forward commands to another host")
		return
	}
	if !isClusterMember(membership, hostID) {
		fail(w, http.StatusConflict, "host is not a member of this cluster")
		return
	}
	s.forwardPeerProxy(w, r, a, hostID, "storage/credentials", 45*time.Second)
}

func (s *Service) deliverStorageCredential(w http.ResponseWriter, r *http.Request) {
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	var v storageCredentialAPIRequest
	if !decodeLimit(w, r, 1<<20, &v) {
		return
	}
	backup, status, msg := validateStorageCredentialDelivery(v, a.store.State.ClusterID)
	if status != 0 {
		fail(w, status, msg)
		return
	}
	if backup {
		membership, err := agent.Membership(a.store)
		if err != nil || membership.MasterHostID != a.store.State.HostID || v.HostID != membership.MasterHostID {
			fail(w, http.StatusConflict, "backup credential must be delivered to the cluster master")
			return
		}
	}
	if v.HostID != a.store.State.HostID {
		membership, err := agent.Membership(a.store)
		if err != nil || membership.MasterHostID != a.store.State.HostID {
			fail(w, http.StatusConflict, "only the cluster master can forward commands to another host")
			return
		}
		if !isClusterMember(membership, v.HostID) {
			fail(w, http.StatusBadRequest, "valid request, cluster, host and bounded credential required")
			return
		}
		extendDeadlines(w, 15*time.Second, 60*time.Second)
		raw, err := json.Marshal(v)
		if err != nil {
			fail(w, http.StatusInternalServerError, "credential encoding failed")
			return
		}
		hdr := http.Header{"Content-Type": []string{"application/json"}}
		resp, err := agent.PeerHostProxy(r.Context(), a.store, v.HostID, http.MethodPost, "storage/credentials", "", hdr, bytes.NewReader(raw), 45*time.Second)
		if err != nil {
			if errors.Is(err, agent.ErrClusterCommandNotFound) {
				fail(w, http.StatusNotFound, "cluster member not found")
				return
			}
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		defer resp.Body.Close()
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		return
	}
	s.saveLocalStorageCredential(w, a.store, v)
}

func (s *Service) saveLocalStorageCredential(w http.ResponseWriter, st *agent.Store, v storageCredentialAPIRequest) {
	handoff := protocol.StorageCredentialHandoff{
		Offer: protocol.StorageCredentialOffer{
			Handle:                "local-" + v.RequestID,
			RequestID:             v.RequestID,
			ClusterID:             v.ClusterID,
			HostID:                v.HostID,
			RepositoryID:          v.RepositoryID,
			RegistrationRequestID: v.RegistrationRequestID,
			ExpiresAt:             time.Now().Add(time.Minute).UTC(),
		},
		Credentials: v.Credentials,
	}
	receipt, err := agent.SaveDirectStorageCredential(st, handoff)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	reply(w, http.StatusCreated, receipt)
}

func (s *Service) retireStorageCredential(w http.ResponseWriter, r *http.Request) {
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	var body struct {
		RequestID string `json:"request_id"`
		ClusterID string `json:"cluster_id"`
		HostID    string `json:"host_id"`
	}
	if !decodeLimit(w, r, 32<<10, &body) {
		return
	}
	if !validRequestID(body.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	if body.ClusterID != a.store.State.ClusterID {
		fail(w, http.StatusBadRequest, "cluster_id does not name this cluster")
		return
	}
	v := protocol.StorageCredentialRetireRequest{
		Receipt:   r.PathValue("receipt"),
		ClusterID: body.ClusterID,
		HostID:    body.HostID,
	}
	if err := protocol.ValidateStorageCredentialRetire(v); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.HostID != a.store.State.HostID {
		membership, err := agent.Membership(a.store)
		if err != nil || membership.MasterHostID != a.store.State.HostID {
			fail(w, http.StatusConflict, "only the cluster master can forward commands to another host")
			return
		}
		if !isClusterMember(membership, body.HostID) {
			fail(w, http.StatusBadRequest, "host_id is not a host of this cluster")
			return
		}
	}
	cmd := protocol.Command{
		OperationID:      body.RequestID,
		Kind:             "storage-credential-retire",
		CredentialRetire: &v,
	}
	s.queueHostCommand(w, r, body.HostID, cmd)
}

// Member-side peer proxy handlers

func (s *Service) peerListStorageCredentials(w http.ResponseWriter, r *http.Request) {
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	receipts, err := agent.ListLocalStorageCredentials(r.Context(), a.store)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	reply(w, http.StatusOK, receipts)
}

func (s *Service) peerDeliverStorageCredential(w http.ResponseWriter, r *http.Request) {
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	var v storageCredentialAPIRequest
	if !decodeLimit(w, r, 1<<20, &v) {
		return
	}
	backup, status, msg := validateStorageCredentialDelivery(v, a.store.State.ClusterID)
	if status != 0 {
		fail(w, status, msg)
		return
	}
	if backup || v.HostID != a.store.State.HostID {
		fail(w, http.StatusConflict, "credential request does not address this host")
		return
	}
	s.saveLocalStorageCredential(w, a.store, v)
}
