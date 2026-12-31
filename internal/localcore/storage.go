// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("GET /api/local/v1/cluster/storage", s.auth(s.listClusterStorage))
		m.HandleFunc("POST /api/local/v1/cluster/storage", s.auth(s.registerClusterStorage))
		m.HandleFunc("POST /api/local/v1/cluster/storage/{id}/update", s.auth(s.updateClusterStorage))
		m.HandleFunc("POST /api/local/v1/cluster/storage/{id}/recheck", s.auth(s.recheckClusterStorage))
		m.HandleFunc("POST /api/local/v1/cluster/storage/{id}/detach", s.auth(s.detachClusterStorage))
		m.HandleFunc("POST /api/local/v1/cluster/storage/{id}/import-vms", s.auth(s.importClusterStorageVMs))
		m.HandleFunc("POST /api/local/v1/cluster/storage/{id}/files", s.auth(s.clusterStorageFiles))
		m.HandleFunc("POST /api/local/v1/cluster/storage/abandon-initialization", s.auth(s.abandonStorageInitialization))
		m.HandleFunc("POST /api/local/v1/storage/discover", s.auth(s.discoverLocalStorage))
		m.HandleFunc("POST /api/local/v1/cluster/hosts/{host_id}/storage/discover", s.auth(s.discoverClusterHostStorage))
		m.HandleFunc("POST /api/local/v1/cluster/storage/zfs/provision", s.auth(s.provisionClusterZFS))
		m.HandleFunc("POST /api/local/v1/cluster/storage/zfs/replace", s.auth(s.replaceClusterZFSDisk))
	})
	registerPeerProxyRoutes(func(s *Service, m *http.ServeMux) {
		handlePeerProxy(m, http.MethodGet, "/storage/inventory", s.peerStorageInventory)
		handlePeerProxy(m, http.MethodPost, "/storage/discover", s.peerStorageDiscover)
		handlePeerProxy(m, http.MethodPost, "/storage/files", s.peerStorageFiles)
	})
}

type storageMemberError struct {
	HostID   string `json:"host_id"`
	Hostname string `json:"hostname,omitempty"`
	Error    string `json:"error"`
}

type storageHostInitiator struct {
	HostID   string `json:"host_id"`
	Hostname string `json:"hostname,omitempty"`
	IQN      string `json:"iqn"`
}

type clusterStorageView struct {
	ClusterID           string                                 `json:"cluster_id"`
	MasterHostID        string                                 `json:"master_host_id"`
	ObservedAt          time.Time                              `json:"observed_at"`
	Repositories        []protocol.StorageRegistration         `json:"repositories"`
	Initializations     []protocol.StorageInitializationResult `json:"initializations"`
	ZFSProvisions       []protocol.ZFSProvisionHostResult      `json:"zfs_provisions"`
	MemberLocalReported bool                                   `json:"member_local_reported"`
	MemberErrors        []storageMemberError                   `json:"member_errors"`
	ISCSIInitiators     []storageHostInitiator                 `json:"iscsi_initiators"`
	JournalComplete     bool                                   `json:"journal_complete"`
}

func isClusterMember(m protocol.ClusterMembership, hostID string) bool {
	return hostID != "" && slices.ContainsFunc(m.Members, func(member protocol.ClusterMember) bool {
		return member.HostID == hostID && member.Status != "ejected"
	})
}

func clusterMemberHostname(m protocol.ClusterMembership, hostID string) string {
	for _, member := range m.Members {
		if member.HostID == hostID {
			if member.Hostname != "" {
				return member.Hostname
			}
			break
		}
	}
	return hostID
}

func fetchMemberStorageSnapshot(ctx context.Context, st *agent.Store, hostID string) (agent.HostStorageSnapshot, error) {
	resp, err := agent.PeerHostProxy(ctx, st, hostID, http.MethodGet, "storage/inventory", "", nil, nil, 8*time.Second)
	if err != nil {
		return agent.HostStorageSnapshot{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = "member storage inventory unavailable"
		}
		return agent.HostStorageSnapshot{}, errors.New(msg)
	}
	var snap agent.HostStorageSnapshot
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&snap); err != nil {
		return agent.HostStorageSnapshot{}, err
	}
	return snap, nil
}

func (s *Service) listClusterStorage(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	extendDeadlines(w, 0, 30*time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	masterSnap := agent.LocalStorageSnapshot(ctx, a.store)
	repos := append([]protocol.StorageRegistration{}, masterSnap.Repositories...)
	seen := map[string]bool{}
	for _, repo := range repos {
		seen[repo.ID] = true
	}

	initiators := []storageHostInitiator{}
	if masterSnap.ISCSIInitiator != "" {
		initiators = append(initiators, storageHostInitiator{
			HostID:   a.store.State.HostID,
			Hostname: clusterMemberHostname(membership, a.store.State.HostID),
			IQN:      masterSnap.ISCSIInitiator,
		})
	}

	type memberResult struct {
		member protocol.ClusterMember
		snap   agent.HostStorageSnapshot
		err    error
	}
	var members []protocol.ClusterMember
	for _, m := range membership.Members {
		if m.HostID != a.store.State.HostID && m.Status != "ejected" {
			members = append(members, m)
		}
	}
	results := make([]memberResult, len(members))
	var wg sync.WaitGroup
	for i, m := range members {
		wg.Add(1)
		go func(idx int, mem protocol.ClusterMember) {
			defer wg.Done()
			mCtx, mCancel := context.WithTimeout(ctx, 8*time.Second)
			defer mCancel()
			snap, err := fetchMemberStorageSnapshot(mCtx, a.store, mem.HostID)
			results[idx] = memberResult{member: mem, snap: snap, err: err}
		}(i, m)
	}
	wg.Wait()

	memberErrors := []storageMemberError{}
	for _, res := range results {
		if res.err != nil {
			memberErrors = append(memberErrors, storageMemberError{
				HostID:   res.member.HostID,
				Hostname: clusterMemberHostname(membership, res.member.HostID),
				Error:    res.err.Error(),
			})
			continue
		}
		if res.snap.ISCSIInitiator != "" {
			initiators = append(initiators, storageHostInitiator{
				HostID:   res.member.HostID,
				Hostname: clusterMemberHostname(membership, res.member.HostID),
				IQN:      res.snap.ISCSIInitiator,
			})
		}
		for _, repo := range res.snap.Repositories {
			if repo.Tombstone || protocol.IsClusterSharedStorage(repo) || repo.ZFSProvisioned || seen[repo.ID] {
				continue
			}
			repo.HostID = res.member.HostID
			seen[repo.ID] = true
			repos = append(repos, repo)
		}
	}

	view := clusterStorageView{
		ClusterID:           membership.ClusterID,
		MasterHostID:        membership.MasterHostID,
		ObservedAt:          time.Now().UTC(),
		Repositories:        repos,
		Initializations:     masterSnap.Initializations,
		ZFSProvisions:       masterSnap.ZFSProvisions,
		MemberLocalReported: len(memberErrors) == 0,
		MemberErrors:        memberErrors,
		ISCSIInitiators:     initiators,
		JournalComplete:     masterSnap.JournalComplete,
	}
	if view.Repositories == nil {
		view.Repositories = []protocol.StorageRegistration{}
	}
	if view.Initializations == nil {
		view.Initializations = []protocol.StorageInitializationResult{}
	}
	if view.ZFSProvisions == nil {
		view.ZFSProvisions = []protocol.ZFSProvisionHostResult{}
	}
	reply(w, http.StatusOK, view)
}

type registerStorageAPIRequest struct {
	RequestID           string                                 `json:"request_id"`
	ClusterID           string                                 `json:"cluster_id"`
	HostID              string                                 `json:"host_id"`
	Name                string                                 `json:"name"`
	Path                string                                 `json:"path,omitempty"`
	Kind                string                                 `json:"kind,omitempty"`
	Source              protocol.StorageSource                 `json:"source,omitempty"`
	CredentialReceipt   string                                 `json:"credential_receipt,omitempty"`
	CredentialRequestID string                                 `json:"credential_request_id,omitempty"`
	Initialization      *protocol.StorageInitializationRequest `json:"initialization,omitempty"`
	Import              *protocol.StorageImportRequest         `json:"import,omitempty"`
}

func (s *Service) registerClusterStorage(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var v registerStorageAPIRequest
	if !decodeLimit(w, r, 64<<10, &v) {
		return
	}
	v.Name = strings.TrimSpace(v.Name)
	if !validRequestID(v.RequestID) || v.Name == "" || len(v.Name) > 100 || v.ClusterID == "" || v.HostID == "" {
		fail(w, http.StatusBadRequest, "name, cluster_id, host_id and stable request_id required")
		return
	}
	if v.ClusterID != membership.ClusterID {
		fail(w, http.StatusBadRequest, "cluster_id does not name this cluster")
		return
	}
	if !isClusterMember(membership, v.HostID) {
		fail(w, http.StatusBadRequest, "host_id is not a host of this cluster")
		return
	}
	if (v.CredentialReceipt == "") != (v.CredentialRequestID == "") || (v.CredentialRequestID != "" && v.CredentialRequestID != v.RequestID) {
		fail(w, http.StatusBadRequest, "credential receipt must be bound to this registration request_id")
		return
	}
	reg := protocol.StorageRegistration{
		ClusterID:           v.ClusterID,
		HostID:              v.HostID,
		Name:                v.Name,
		Path:                v.Path,
		Kind:                v.Kind,
		Source:              v.Source,
		CredentialReceipt:   v.CredentialReceipt,
		CredentialRequestID: v.CredentialRequestID,
		OperationID:         v.RequestID,
		Status:              "queued",
	}
	if protocol.IsClusterSharedStorage(reg) && v.HostID != membership.MasterHostID {
		fail(w, http.StatusBadRequest, "shared storage is registered on the cluster master")
		return
	}
	if reg.StorageKind() == protocol.StorageKindSMB && v.CredentialReceipt == "" {
		fail(w, http.StatusBadRequest, "SMB storage needs a credential receipt")
		return
	}
	if err := protocol.ValidateStorageRegistrationRequest(reg, v.Initialization, v.Import); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	// Deterministic ID for non-initialization/non-import registrations so retries stay identical.
	// Initialization and import require empty ID so Core allocates/restores the canonical ID.
	if v.Initialization == nil && v.Import == nil {
		reg.ID = derivedResourceID("storage", v.RequestID)
	}
	cmd := protocol.Command{
		OperationID:           v.RequestID,
		Kind:                  "storage-register",
		Storage:               &reg,
		StorageInitialization: v.Initialization,
		StorageImport:         v.Import,
	}
	_ = a
	s.queueHostCommand(w, r, v.HostID, cmd)
}

type storageLifecycleAPIRequest struct {
	RequestID          string                        `json:"request_id"`
	ClusterID          string                        `json:"cluster_id"`
	HostID             string                        `json:"host_id"`
	ExpectedGeneration uint64                        `json:"expected_generation,omitempty"`
	Registration       *protocol.StorageRegistration `json:"registration,omitempty"`
	CredentialReceipt  string                        `json:"credential_receipt,omitempty"`
}

func (s *Service) updateClusterStorage(w http.ResponseWriter, r *http.Request) {
	s.clusterStorageLifecycle(w, r, "update")
}

func (s *Service) recheckClusterStorage(w http.ResponseWriter, r *http.Request) {
	s.clusterStorageLifecycle(w, r, "recheck")
}

func (s *Service) detachClusterStorage(w http.ResponseWriter, r *http.Request) {
	s.clusterStorageLifecycle(w, r, "detach")
}

func (s *Service) clusterStorageLifecycle(w http.ResponseWriter, r *http.Request, action string) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var body storageLifecycleAPIRequest
	if !decodeLimit(w, r, 64<<10, &body) {
		return
	}
	id := r.PathValue("id")
	if id == "" || !validRequestID(body.RequestID) || body.ClusterID == "" || body.HostID == "" {
		fail(w, http.StatusBadRequest, "repository, cluster_id, host_id and stable request_id required")
		return
	}
	if body.ClusterID != membership.ClusterID {
		fail(w, http.StatusBadRequest, "cluster_id does not name this cluster")
		return
	}
	if !isClusterMember(membership, body.HostID) {
		fail(w, http.StatusBadRequest, "host_id is not a host of this cluster")
		return
	}
	if body.Registration != nil {
		body.Registration.ID = ""
		body.Registration.ClusterID = body.ClusterID
		body.Registration.HostID = body.HostID
		body.Registration.Name = strings.TrimSpace(body.Registration.Name)
		if body.Registration.Name == "" || len(body.Registration.Name) > 100 {
			fail(w, http.StatusBadRequest, "an update keeps the kind and needs a name")
			return
		}
	}
	v := protocol.StorageLifecycleRequest{
		Action:             action,
		RepositoryID:       id,
		ClusterID:          body.ClusterID,
		HostID:             body.HostID,
		ExpectedGeneration: body.ExpectedGeneration,
		Registration:       body.Registration,
		CredentialReceipt:  body.CredentialReceipt,
	}
	if err := protocol.ValidateStorageLifecycle(v); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}

	// Precheck against current repository state only when this request_id is not already journaled
	// on the target host, so exact retries always replay 200.
	alreadyKnown := false
	if body.HostID == a.store.State.HostID {
		alreadyKnown = s.clusterCommandKnown(r.Context(), body.RequestID)
	} else {
		if _, status, err := agent.PeerGetHostCommand(r.Context(), a.store, body.HostID, body.RequestID); err == nil && status == http.StatusOK {
			alreadyKnown = true
		}
	}
	if !alreadyKnown {
		var hostRepos []protocol.StorageRegistration
		if body.HostID == a.store.State.HostID {
			hostRepos = agent.LocalStorageSnapshot(r.Context(), a.store).Repositories
		} else {
			extendDeadlines(w, 0, 45*time.Second)
			snap, err := fetchMemberStorageSnapshot(r.Context(), a.store, body.HostID)
			if err != nil {
				fail(w, http.StatusBadGateway, err.Error())
				return
			}
			hostRepos = snap.Repositories
		}
		idx := slices.IndexFunc(hostRepos, func(repo protocol.StorageRegistration) bool {
			return repo.ID == id && !repo.Tombstone
		})
		if idx < 0 {
			fail(w, http.StatusNotFound, "storage repository is not adopted on this host")
			return
		}
		current := hostRepos[idx]
		if current.Generation != body.ExpectedGeneration {
			fail(w, http.StatusConflict, "storage repository generation changed; recheck and retry")
			return
		}
		if action == "update" {
			if err := protocol.ValidateStorageUpdate(current, v); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
		}
	}

	cmd := protocol.Command{
		OperationID:      body.RequestID,
		Kind:             "storage-" + action,
		StorageLifecycle: &v,
	}
	s.queueHostCommand(w, r, body.HostID, cmd)
}

type storageImportVMsAPIRequest struct {
	RequestID              string            `json:"request_id"`
	ClusterID              string            `json:"cluster_id"`
	NetworkMap             map[string]string `json:"network_map,omitempty"`
	Placement              string            `json:"placement,omitempty"`
	HostMap                map[string]string `json:"host_map,omitempty"`
	AllowUnrecordedVolumes []string          `json:"allow_unrecorded_volumes,omitempty"`
	SnapshotSettlements    map[string]string `json:"snapshot_settlements,omitempty"`
}

func (s *Service) importClusterStorageVMs(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var body storageImportVMsAPIRequest
	if !decodeLimit(w, r, 64<<10, &body) {
		return
	}
	id := r.PathValue("id")
	if id == "" || !validRequestID(body.RequestID) || body.ClusterID == "" {
		fail(w, http.StatusBadRequest, "repository, cluster_id and stable request_id required")
		return
	}
	if body.ClusterID != membership.ClusterID {
		fail(w, http.StatusBadRequest, "cluster_id does not name this cluster")
		return
	}
	v := protocol.StorageImportVMsRequest{
		StorageID:              id,
		NetworkMap:             body.NetworkMap,
		Placement:              body.Placement,
		HostMap:                body.HostMap,
		AllowUnrecordedVolumes: body.AllowUnrecordedVolumes,
		SnapshotSettlements:    body.SnapshotSettlements,
	}
	if err := v.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, hostID := range v.HostMap {
		if !isClusterMember(membership, hostID) {
			fail(w, http.StatusBadRequest, "a placement host is not in this cluster")
			return
		}
	}
	// The master refuses a repository it keeps no record of, its own or a member's.
	cmd := protocol.Command{
		OperationID:      body.RequestID,
		Kind:             "storage-import-vms",
		StorageImportVMs: &v,
	}
	s.queueMaster(w, r, cmd)
}

type storageFilesAPIRequest struct {
	HostID   string `json:"host_id"`
	Action   string `json:"action"`
	Path     string `json:"path"`
	Confirm  string `json:"confirm,omitempty"`
	Identity string `json:"identity,omitempty"`
	// DiscardWaitingVM confirms deleting a VM that is waiting to be recovered.
	DiscardWaitingVM bool `json:"discard_waiting_vm,omitempty"`
}

func (s *Service) clusterStorageFiles(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	extendDeadlines(w, 30*time.Second, 2*time.Minute+15*time.Second)
	var body storageFilesAPIRequest
	if !decodeLimit(w, r, 64<<10, &body) {
		return
	}
	req := protocol.StorageFilesRequest{
		StorageID:        r.PathValue("id"),
		Action:           body.Action,
		Path:             body.Path,
		Confirm:          body.Confirm,
		Identity:         body.Identity,
		DiscardWaitingVM: body.DiscardWaitingVM,
	}
	if body.HostID == "" {
		fail(w, http.StatusBadRequest, "invalid host")
		return
	}
	if err := req.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if !isClusterMember(membership, body.HostID) {
		fail(w, http.StatusNotFound, "storage repository is not registered in this cluster")
		return
	}
	if body.HostID != a.store.State.HostID {
		if protocol.StorageVolumeAction(req.Action) {
			fail(w, http.StatusConflict, "iSCSI operations require the cluster master")
			return
		}
		payload, err := json.Marshal(req)
		if err != nil {
			fail(w, http.StatusInternalServerError, "storage files encoding failed")
			return
		}
		hdr := http.Header{"Content-Type": []string{"application/json"}}
		resp, err := agent.PeerHostProxy(r.Context(), a.store, body.HostID, http.MethodPost, "storage/files", "", hdr, bytes.NewReader(payload), 2*time.Minute)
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
	s.serveLocalStorageFiles(w, r, a.store, req)
}

func (s *Service) serveLocalStorageFiles(w http.ResponseWriter, r *http.Request, st *agent.Store, req protocol.StorageFilesRequest) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	res := agent.ExecuteStorageFilesRequest(ctx, st, protocol.ClusterRequest{
		RequestID:    "local-files",
		ClusterID:    st.State.ClusterID,
		HostID:       st.State.HostID,
		Action:       "storage-files",
		StorageFiles: &req,
	})
	if res.Status != "succeeded" {
		if strings.Contains(res.Error, "not registered on this host") {
			fail(w, http.StatusNotFound, "storage repository is not registered in this cluster")
			return
		}
		fail(w, http.StatusConflict, res.Error)
		return
	}
	reply(w, http.StatusOK, res.StorageFiles)
}

func (s *Service) abandonStorageInitialization(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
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
	if !validRequestID(body.RequestID) || body.ClusterID == "" || body.HostID == "" {
		fail(w, http.StatusBadRequest, "request_id of the initialization, cluster_id and host_id required")
		return
	}
	if body.ClusterID != membership.ClusterID {
		fail(w, http.StatusBadRequest, "cluster_id does not name this cluster")
		return
	}
	if !isClusterMember(membership, body.HostID) {
		fail(w, http.StatusBadRequest, "host_id is not a host of this cluster")
		return
	}
	s.askMaster(w, r, 2*time.Minute, func(ctx context.Context, st *agent.Store) (any, error) {
		return agent.ExecuteStorageAbandonInitialization(ctx, st, protocol.ClusterRequest{
			RequestID: body.RequestID,
			ClusterID: body.ClusterID,
			HostID:    body.HostID,
			Action:    "storage-abandon-initialization",
		}), nil
	})
}

func (s *Service) discoverLocalStorage(w http.ResponseWriter, r *http.Request) {
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	extendDeadlines(w, 30*time.Second, 60*time.Second)
	var req protocol.StorageDiscoveryRequest
	if !decodeLimit(w, r, 64<<10, &req) {
		return
	}
	if !validRequestID(req.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	if req.ClusterID != a.store.State.ClusterID {
		fail(w, http.StatusBadRequest, "cluster_id does not name this cluster")
		return
	}
	if req.HostID != a.store.State.HostID {
		fail(w, http.StatusBadRequest, "host_id must name this host; use cluster/hosts/{host_id}/storage/discover for another host")
		return
	}
	if err := protocol.ValidateStorageDiscovery(req); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Kind == protocol.StorageKindISCSI {
		if m, err := agent.Membership(a.store); err != nil || m.MasterHostID != a.store.State.HostID {
			fail(w, http.StatusConflict, "iSCSI operations require the cluster master")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	reply(w, http.StatusOK, agent.DiscoverLocalStorage(ctx, a.store, req))
}

func (s *Service) discoverClusterHostStorage(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	extendDeadlines(w, 30*time.Second, 60*time.Second)
	var req protocol.StorageDiscoveryRequest
	if !decodeLimit(w, r, 64<<10, &req) {
		return
	}
	hostID := r.PathValue("host_id")
	if !validRequestID(req.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	if req.ClusterID != membership.ClusterID {
		fail(w, http.StatusBadRequest, "cluster_id does not name this cluster")
		return
	}
	if req.HostID != hostID {
		fail(w, http.StatusBadRequest, "host_id must match the path")
		return
	}
	if !isClusterMember(membership, hostID) {
		fail(w, http.StatusNotFound, "host is not a member of this cluster")
		return
	}
	if err := protocol.ValidateStorageDiscovery(req); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Kind == protocol.StorageKindISCSI && hostID != membership.MasterHostID {
		fail(w, http.StatusConflict, "iSCSI operations require the cluster master")
		return
	}
	if hostID == a.store.State.HostID {
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		reply(w, http.StatusOK, agent.DiscoverLocalStorage(ctx, a.store, req))
		return
	}
	raw, err := json.Marshal(req)
	if err != nil {
		fail(w, http.StatusInternalServerError, "discovery request encoding failed")
		return
	}
	hdr := http.Header{"Content-Type": []string{"application/json"}}
	resp, err := agent.PeerHostProxy(r.Context(), a.store, hostID, http.MethodPost, "storage/discover", "", hdr, bytes.NewReader(raw), 50*time.Second)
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
}

type zfsProvisionAPIRequest struct {
	RequestID    string                      `json:"request_id"`
	RepositoryID string                      `json:"repository_id,omitempty"`
	Name         string                      `json:"name"`
	ClusterID    string                      `json:"cluster_id"`
	Scope        string                      `json:"scope"`
	Hosts        []protocol.ZFSProvisionHost `json:"hosts"`
}

func (s *Service) provisionClusterZFS(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var body zfsProvisionAPIRequest
	if !decodeLimit(w, r, 128<<10, &body) {
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if !validRequestID(body.RequestID) || body.Name == "" || body.ClusterID == "" {
		fail(w, http.StatusBadRequest, "name, cluster_id and stable request_id required")
		return
	}
	if body.ClusterID != membership.ClusterID {
		fail(w, http.StatusBadRequest, "cluster_id does not name this cluster")
		return
	}
	req := protocol.ZFSProvisionRequest{
		RepositoryID: body.RepositoryID,
		Name:         body.Name,
		ClusterID:    body.ClusterID,
		Scope:        body.Scope,
		Hosts:        body.Hosts,
	}
	if err := protocol.ValidateZFSProvision(req); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, host := range req.Hosts {
		if !isClusterMember(membership, host.HostID) {
			fail(w, http.StatusConflict, "selected host must be fresh, active and in the selected cluster")
			return
		}
	}
	cmd := protocol.Command{
		OperationID:  body.RequestID,
		Kind:         "storage-zfs-provision",
		ZFSProvision: &req,
	}
	s.queueMaster(w, r, cmd)
}

type zfsReplaceAPIRequest struct {
	RequestID    string                      `json:"request_id"`
	RepositoryID string                      `json:"repository_id"`
	ClusterID    string                      `json:"cluster_id"`
	HostID       string                      `json:"host_id"`
	OldDevice    string                      `json:"old_device"`
	Device       protocol.ZFSProvisionDevice `json:"device"`
}

func (s *Service) replaceClusterZFSDisk(w http.ResponseWriter, r *http.Request) {
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	var body zfsReplaceAPIRequest
	if !decodeLimit(w, r, 64<<10, &body) {
		return
	}
	if !validRequestID(body.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	if body.ClusterID != membership.ClusterID {
		fail(w, http.StatusBadRequest, "cluster_id does not name this cluster")
		return
	}
	if !isClusterMember(membership, body.HostID) {
		fail(w, http.StatusBadRequest, "host_id is not a host of this cluster")
		return
	}
	req := protocol.ZFSReplaceRequest{
		OperationID:  body.RequestID,
		RepositoryID: body.RepositoryID,
		ClusterID:    body.ClusterID,
		HostID:       body.HostID,
		OldDevice:    body.OldDevice,
		Device:       body.Device,
	}
	if err := req.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	cmd := protocol.Command{
		OperationID: body.RequestID,
		Kind:        "storage-zfs-replace",
		ZFSReplace:  &req,
	}
	s.queueMaster(w, r, cmd)
}

// Member-side proxy handlers authenticate the master over mTLS.

func (s *Service) peerStorageInventory(w http.ResponseWriter, r *http.Request) {
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	reply(w, http.StatusOK, agent.LocalStorageSnapshot(ctx, a.store))
}

func (s *Service) peerStorageDiscover(w http.ResponseWriter, r *http.Request) {
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	var req protocol.StorageDiscoveryRequest
	if !decodeLimit(w, r, 64<<10, &req) {
		return
	}
	if req.ClusterID != a.store.State.ClusterID || req.HostID != a.store.State.HostID || protocol.ValidateStorageDiscovery(req) != nil {
		fail(w, http.StatusBadRequest, "invalid storage discovery request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	reply(w, http.StatusOK, agent.DiscoverLocalStorage(ctx, a.store, req))
}

func (s *Service) peerStorageFiles(w http.ResponseWriter, r *http.Request) {
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	var req protocol.StorageFilesRequest
	if !decodeLimit(w, r, 64<<10, &req) {
		return
	}
	if err := req.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.serveLocalStorageFiles(w, r, a.store, req)
}
