// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("GET /api/local/v1/cluster/media", s.auth(s.listClusterMedia))
		m.HandleFunc("POST /api/local/v1/cluster/media/download", s.auth(s.downloadClusterMedia))
		m.HandleFunc("POST /api/local/v1/cluster/media", s.auth(s.uploadClusterMedia))
		m.HandleFunc("DELETE /api/local/v1/cluster/media/{id}", s.auth(s.deleteClusterMedia))
	})
	registerPeerProxyRoutes(func(s *Service, m *http.ServeMux) {
		handlePeerProxy(m, http.MethodGet, "/media/inventory", s.peerMediaInventory)
		handlePeerProxy(m, http.MethodPost, "/media/upload", s.peerMediaUpload)
		handlePeerProxy(m, http.MethodPost, "/media/discard", s.peerMediaDiscard)
	})
}

const mediaRequestRefusal = "storage_id, stable request_id and .iso filename required"
const mediaNotClusterStorage = "selected storage must be verified storage of a host in this cluster"

type mediaLibraryResponse struct {
	ClusterID           string                    `json:"cluster_id"`
	Media               []agent.LocalMediaItem    `json:"media"`
	Imports             []agent.LocalMediaImport  `json:"imports"`
	Uploads             []agent.LocalMediaUpload  `json:"uploads"`
	Storage             []agent.LocalMediaStorage `json:"storage"`
	MemberStorageListed bool                      `json:"member_storage_listed"`
	MemberErrors        []storageMemberError      `json:"member_errors"`
	UsageError          string                    `json:"usage_error"`
}

func validMediaName(name string) bool {
	if strings.TrimSpace(name) == "" || len(name) > 200 || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "\r\n\x00/\\") {
		return false
	}
	return strings.HasSuffix(strings.ToLower(name), ".iso")
}

func validMediaSHA256(sum string) bool {
	if len(sum) != 64 {
		return false
	}
	_, err := hex.DecodeString(sum)
	return err == nil
}

func fetchMemberMediaSnapshot(ctx context.Context, st *agent.Store, hostID string) (agent.HostMediaSnapshot, error) {
	resp, err := agent.PeerHostProxy(ctx, st, hostID, http.MethodGet, "media/inventory", "", nil, nil, 8*time.Second)
	if err != nil {
		return agent.HostMediaSnapshot{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = "member media inventory unavailable"
		}
		return agent.HostMediaSnapshot{}, errors.New(msg)
	}
	var snap agent.HostMediaSnapshot
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&snap); err != nil {
		return agent.HostMediaSnapshot{}, err
	}
	return snap, nil
}

func (s *Service) collectClusterMedia(ctx context.Context, st *agent.Store, membership protocol.ClusterMembership) mediaLibraryResponse {
	masterSnap := agent.LocalMediaSnapshot(ctx, st)
	media := append([]agent.LocalMediaItem{}, masterSnap.Media...)
	imports := append([]agent.LocalMediaImport{}, masterSnap.Imports...)
	uploads := append([]agent.LocalMediaUpload{}, masterSnap.Uploads...)
	storage := append([]agent.LocalMediaStorage{}, masterSnap.Storage...)

	seenMedia := map[string]bool{}
	for _, m := range media {
		seenMedia[m.ID] = true
	}
	seenImports := map[string]bool{}
	for _, imp := range imports {
		seenImports[imp.OperationID] = true
	}
	seenUploads := map[string]bool{}
	for _, u := range uploads {
		seenUploads[u.RequestID] = true
	}
	seenStorage := map[string]bool{}
	sharedStorage := map[string]bool{}
	for _, repo := range storage {
		seenStorage[repo.ID] = true
		if repo.Shared {
			sharedStorage[repo.ID] = true
		}
	}

	type memberResult struct {
		member protocol.ClusterMember
		snap   agent.HostMediaSnapshot
		err    error
	}
	var members []protocol.ClusterMember
	for _, m := range membership.Members {
		if m.HostID != st.State.HostID && m.Status != "ejected" {
			members = append(members, m)
		}
	}
	results := make([]memberResult, len(members))
	var wg sync.WaitGroup
	for i, m := range members {
		wg.Add(1)
		go func(idx int, mem protocol.ClusterMember) {
			defer wg.Done()
			mCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			snap, err := fetchMemberMediaSnapshot(mCtx, st, mem.HostID)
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
		for _, repo := range res.snap.Storage {
			if repo.Shared || seenStorage[repo.ID] {
				continue
			}
			repo.HostID = res.member.HostID
			seenStorage[repo.ID] = true
			storage = append(storage, repo)
		}
		for _, m := range res.snap.Media {
			if sharedStorage[m.StorageID] || seenMedia[m.ID] {
				continue
			}
			m.HostID = res.member.HostID
			if m.UsedBy == nil {
				m.UsedBy = []agent.LocalMediaUse{}
			}
			seenMedia[m.ID] = true
			media = append(media, m)
		}
		for _, imp := range res.snap.Imports {
			if seenImports[imp.OperationID] {
				continue
			}
			imp.Media.HostID = res.member.HostID
			imp.Media.URL = ""
			seenImports[imp.OperationID] = true
			imports = append(imports, imp)
		}
		for _, u := range res.snap.Uploads {
			if seenUploads[u.RequestID] {
				continue
			}
			seenUploads[u.RequestID] = true
			uploads = append(uploads, u)
		}
	}

	uses, usageErr := agent.ClusterMediaUsage(ctx, st)
	for i := range media {
		if u := uses[media[i].ID]; len(u) > 0 {
			media[i].UsedBy = u
		} else {
			media[i].UsedBy = []agent.LocalMediaUse{}
		}
	}
	for i := range imports {
		imports[i].Media.URL = ""
		if imports[i].Media.UsedBy == nil {
			imports[i].Media.UsedBy = []agent.LocalMediaUse{}
		}
	}
	sort.Slice(media, func(i, j int) bool {
		a, b := strings.ToLower(media[i].Name), strings.ToLower(media[j].Name)
		if a != b {
			return a < b
		}
		return media[i].ID < media[j].ID
	})

	return mediaLibraryResponse{
		ClusterID:           membership.ClusterID,
		Media:               media,
		Imports:             imports,
		Uploads:             uploads,
		Storage:             storage,
		MemberStorageListed: len(memberErrors) == 0,
		MemberErrors:        memberErrors,
		UsageError:          usageErr,
	}
}

func (s *Service) listClusterMedia(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	extendDeadlines(w, 0, 30*time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	reply(w, http.StatusOK, s.collectClusterMedia(ctx, a.store, membership))
}

type mediaDownloadAPIRequest struct {
	RequestID string `json:"request_id"`
	StorageID string `json:"storage_id"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256,omitempty"`
}

func (s *Service) downloadClusterMedia(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	extendDeadlines(w, 15*time.Second, 60*time.Second)
	var v mediaDownloadAPIRequest
	if !decodeLimit(w, r, 32<<10, &v) {
		return
	}
	if !validRequestID(v.RequestID) || v.StorageID == "" || !validMediaName(v.Name) {
		fail(w, http.StatusBadRequest, mediaRequestRefusal)
		return
	}
	if err := protocol.ValidateISOURL(v.URL); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if v.SHA256 != "" {
		fail(w, http.StatusBadRequest, "sha256 verification is only supported for direct ISO uploads, not URL downloads")
		return
	}

	lib := s.collectClusterMedia(r.Context(), a.store, membership)
	idx := slices.IndexFunc(lib.Storage, func(repo agent.LocalMediaStorage) bool {
		return repo.ID == v.StorageID
	})
	if idx < 0 {
		fail(w, http.StatusConflict, mediaNotClusterStorage)
		return
	}
	targetHost := lib.Storage[idx].HostID
	if targetHost == a.store.State.HostID {
		if _, oldCmd, found, err := agent.GetJournalCommand(r.Context(), a.store, v.RequestID); err == nil && found && oldCmd != nil && oldCmd.Kind == "iso-import" && oldCmd.Media != nil {
			cmd := protocol.Command{
				OperationID: v.RequestID,
				Kind:        "iso-import",
				Media: &protocol.Media{
					ID:          oldCmd.Media.ID,
					ClusterID:   membership.ClusterID,
					HostID:      targetHost,
					StorageID:   v.StorageID,
					Name:        v.Name,
					File:        oldCmd.Media.File,
					URL:         v.URL,
					OperationID: v.RequestID,
					Status:      "queued",
				},
			}
			s.queueHostCommand(w, r, targetHost, cmd)
			return
		}
	}
	base := protocol.ISOFileName(v.Name, v.RequestID)
	relPath := protocol.NexShareISODir + "/" + base
	mediaID := protocol.MediaIDForFile(v.StorageID, relPath)
	// A retry keeps the path its request chose, on whichever host the import runs.
	if i := slices.IndexFunc(lib.Imports, func(imp agent.LocalMediaImport) bool { return imp.OperationID == v.RequestID }); i >= 0 {
		relPath, mediaID = lib.Imports[i].Media.File, lib.Imports[i].Media.ID
	} else if i := slices.IndexFunc(lib.Media, func(m agent.LocalMediaItem) bool { return m.OperationID == v.RequestID }); i >= 0 {
		relPath, mediaID = lib.Media[i].File, lib.Media[i].ID
	} else if slices.ContainsFunc(lib.Media, func(m agent.LocalMediaItem) bool {
		return m.ID == mediaID && m.OperationID != v.RequestID
	}) ||
		slices.ContainsFunc(lib.Imports, func(imp agent.LocalMediaImport) bool {
			return imp.Media.ID == mediaID && imp.OperationID != v.RequestID
		}) {
		dot := strings.LastIndex(base, ".")
		suffix := derivedResourceID("media", v.RequestID)[:8]
		if dot > 0 {
			relPath = protocol.NexShareISODir + "/" + base[:dot] + "-" + suffix + base[dot:]
		} else {
			relPath = protocol.NexShareISODir + "/" + base + "-" + suffix
		}
		mediaID = protocol.MediaIDForFile(v.StorageID, relPath)
	}
	cmd := protocol.Command{
		OperationID: v.RequestID,
		Kind:        "iso-import",
		Media: &protocol.Media{
			ID:          mediaID,
			ClusterID:   membership.ClusterID,
			HostID:      targetHost,
			StorageID:   v.StorageID,
			Name:        v.Name,
			File:        relPath,
			URL:         v.URL,
			OperationID: v.RequestID,
			Status:      "queued",
		},
	}
	s.queueHostCommand(w, r, targetHost, cmd)
}

func parseMediaUploadQuery(r *http.Request) (reqID, storageID, name, wantSHA string, errMsg string) {
	q := r.URL.Query()
	for k := range q {
		switch k {
		case "request_id", "storage_id", "name", "sha256":
		default:
			return "", "", "", "", "unknown query parameter " + k
		}
	}
	reqID = q.Get("request_id")
	storageID = q.Get("storage_id")
	name = q.Get("name")
	wantSHA = strings.ToLower(q.Get("sha256"))
	if !validRequestID(reqID) || storageID == "" || !validMediaName(name) {
		return "", "", "", "", mediaRequestRefusal
	}
	if wantSHA != "" && !validMediaSHA256(wantSHA) {
		return "", "", "", "", "sha256 must be 64 hexadecimal digits"
	}
	return reqID, storageID, name, wantSHA, ""
}

func (s *Service) uploadClusterMedia(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	extendDeadlines(w, -1, -1)
	reqID, storageID, name, wantSHA, errMsg := parseMediaUploadQuery(r)
	if errMsg != "" {
		fail(w, http.StatusBadRequest, errMsg)
		return
	}
	// Journaled request_id replay fast-path on master: verify matching inputs before answering 200.
	if op, oldCmd, found, err := agent.GetJournalCommand(r.Context(), a.store, reqID); err == nil && found {
		if oldCmd == nil || oldCmd.Kind != "iso-import" || oldCmd.Media == nil ||
			oldCmd.Media.StorageID != storageID || oldCmd.Media.Name != name ||
			(wantSHA != "" && !strings.EqualFold(oldCmd.Media.SHA256, wantSHA)) {
			fail(w, http.StatusConflict, agent.ErrClusterCommandConflict.Error())
			return
		}
		reply(w, http.StatusOK, agent.ClusterOperation{
			OperationID: op.OperationID,
			Kind:        op.Kind,
			Status:      op.Status,
			Error:       op.Error,
		})
		return
	}

	lib := s.collectClusterMedia(r.Context(), a.store, membership)
	idx := slices.IndexFunc(lib.Storage, func(repo agent.LocalMediaStorage) bool {
		return repo.ID == storageID
	})
	if idx < 0 {
		fail(w, http.StatusConflict, mediaNotClusterStorage)
		return
	}
	targetHost := lib.Storage[idx].HostID
	if targetHost != a.store.State.HostID {
		// Relay streaming body directly to the member that owns the target storage.
		resp, err := agent.PeerHostProxy(r.Context(), a.store, targetHost, http.MethodPost, "media/upload", r.URL.RawQuery, r.Header, r.Body, 0)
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

	cmd, status, err := agent.StageAndPublishLocalMedia(r.Context(), a.store, agent.LocalMediaUploadParams{
		RequestID:      reqID,
		MediaID:        derivedResourceID("media", reqID),
		StorageID:      storageID,
		Name:           name,
		ExpectedSHA256: wantSHA,
	}, r.ContentLength, r.Body)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	s.submitClusterCommand(w, r, cmd)
}

func (s *Service) deleteClusterMedia(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	extendDeadlines(w, 15*time.Second, 60*time.Second)
	var body struct {
		RequestID string `json:"request_id"`
		Action    string `json:"action"`
	}
	if !decodeLimit(w, r, 32<<10, &body) {
		return
	}
	if !validRequestID(body.RequestID) {
		fail(w, http.StatusBadRequest, "stable request_id required to remove an imported ISO")
		return
	}
	// A failed import and a published ISO can share a file's ID, so the caller must say which it
	// means: a discard never removes a file, and a removal never discards.
	if body.Action != "remove" && body.Action != "discard" {
		fail(w, http.StatusBadRequest, "action must be remove or discard")
		return
	}
	id := r.PathValue("id")
	if id == "" {
		fail(w, http.StatusNotFound, "media not found")
		return
	}
	if op, oldCmd, found, err := agent.GetJournalCommand(r.Context(), a.store, body.RequestID); err == nil && found {
		if body.Action != "remove" || oldCmd == nil || oldCmd.Kind != "media-remove" || oldCmd.ResourceLifecycle == nil || oldCmd.ResourceLifecycle.ResourceID != id {
			fail(w, http.StatusConflict, agent.ErrClusterCommandConflict.Error())
			return
		}
		reply(w, http.StatusOK, agent.ClusterOperation{
			OperationID: op.OperationID,
			Kind:        op.Kind,
			Status:      op.Status,
			Error:       op.Error,
		})
		return
	}
	if body.Action == "discard" {
		s.discardClusterMediaImport(w, r, a, membership, id, body.RequestID)
		return
	}
	if _, discarded, err := agent.MediaDiscardReplayed(a.store, body.RequestID, id); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	} else if discarded {
		fail(w, http.StatusConflict, agent.ErrClusterCommandConflict.Error())
		return
	}
	if _, discarded := memberDiscardReplay(r.Context(), a.store, membership, id, body.RequestID); discarded {
		fail(w, http.StatusConflict, agent.ErrClusterCommandConflict.Error())
		return
	}
	lib := s.collectClusterMedia(r.Context(), a.store, membership)
	if idx := slices.IndexFunc(lib.Media, func(m agent.LocalMediaItem) bool { return m.ID == id }); idx >= 0 {
		item := lib.Media[idx]
		if len(item.UsedBy) > 0 {
			names := make([]string, 0, len(item.UsedBy))
			for _, u := range item.UsedBy {
				name := u.Name
				if name == "" {
					name = u.VMID
				}
				names = append(names, name)
			}
			slices.Sort(names)
			names = slices.Compact(names)
			fail(w, http.StatusConflict, "eject this ISO from "+strings.Join(names, ", ")+" before removing it")
			return
		}
		cmd := protocol.Command{
			OperationID: body.RequestID,
			Kind:        "media-remove",
			ResourceLifecycle: &protocol.ResourceLifecycleRequest{
				Resource:           "media",
				Action:             "remove",
				ResourceID:         id,
				ClusterID:          membership.ClusterID,
				HostID:             item.HostID,
				ExpectedGeneration: 1,
			},
		}
		s.queueHostCommand(w, r, item.HostID, cmd)
		return
	}

	// A removal already journaled on a member under this request is replayed.
	if op, found := memberJournalCommand(r.Context(), a.store, membership, body.RequestID); found {
		if op.Kind != "media-remove" {
			fail(w, http.StatusConflict, agent.ErrClusterCommandConflict.Error())
			return
		}
		reply(w, http.StatusOK, agent.ClusterOperation{
			OperationID: op.OperationID,
			Kind:        op.Kind,
			Status:      op.Status,
			Error:       op.Error,
		})
		return
	}

	fail(w, http.StatusNotFound, "media not found")
}

// memberJournalCommand is the command another member journaled under requestID, if one did. Members
// are asked at once; the first in membership order that has one answers.
func memberJournalCommand(ctx context.Context, st *agent.Store, membership protocol.ClusterMembership, requestID string) (agent.JournalOperation, bool) {
	var hosts []string
	for _, m := range membership.Members {
		if m.HostID != st.State.HostID && m.Status != "ejected" {
			hosts = append(hosts, m.HostID)
		}
	}
	ops := make([]agent.JournalOperation, len(hosts))
	found := make([]bool, len(hosts))
	var wg sync.WaitGroup
	for i, hostID := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if op, status, err := agent.PeerGetHostCommand(ctx, st, hostID, requestID); err == nil && status == http.StatusOK {
				ops[i], found[i] = op, true
			}
		}()
	}
	wg.Wait()
	for i := range hosts {
		if found[i] {
			return ops[i], true
		}
	}
	return agent.JournalOperation{}, false
}

// discardClusterMediaImport discards a failed or interrupted import on the host that ran it. A
// retry whose first answer was lost is replayed from the record the discarding host kept.
func (s *Service) discardClusterMediaImport(w http.ResponseWriter, r *http.Request, a *runningAgent, membership protocol.ClusterMembership, id, requestID string) {
	if res, ok, err := agent.MediaDiscardReplayed(a.store, requestID, id); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	} else if ok {
		reply(w, http.StatusOK, res)
		return
	}
	if answer, found := memberDiscardReplay(r.Context(), a.store, membership, id, requestID); found {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(answer)
		return
	}
	// A request a member journaled as a command (a removal) is not reused for a discard.
	if _, found := memberJournalCommand(r.Context(), a.store, membership, requestID); found {
		fail(w, http.StatusConflict, agent.ErrClusterCommandConflict.Error())
		return
	}
	lib := s.collectClusterMedia(r.Context(), a.store, membership)
	idx := slices.IndexFunc(lib.Imports, func(imp agent.LocalMediaImport) bool { return imp.Media.ID == id })
	if idx < 0 {
		fail(w, http.StatusNotFound, "no failed import to discard")
		return
	}
	imp := lib.Imports[idx]
	if imp.Status == "pending" {
		fail(w, http.StatusConflict, "this import is still running; wait for its task to finish")
		return
	}
	if imp.Media.HostID == a.store.State.HostID {
		res, status, err := agent.DiscardFailedMediaImport(r.Context(), a.store, id, requestID)
		if err != nil {
			fail(w, status, err.Error())
			return
		}
		reply(w, http.StatusOK, res)
		return
	}
	resp, err := memberMediaDiscard(r.Context(), a.store, imp.Media.HostID, id, requestID, false)
	if err != nil {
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

// Member-side peer proxy handlers

func (s *Service) peerMediaInventory(w http.ResponseWriter, r *http.Request) {
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	reply(w, http.StatusOK, agent.LocalMediaSnapshot(ctx, a.store))
}

func (s *Service) peerMediaUpload(w http.ResponseWriter, r *http.Request) {
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	extendDeadlines(w, -1, -1)
	reqID, storageID, name, wantSHA, errMsg := parseMediaUploadQuery(r)
	if errMsg != "" {
		fail(w, http.StatusBadRequest, errMsg)
		return
	}
	if op, oldCmd, found, err := agent.GetJournalCommand(r.Context(), a.store, reqID); err == nil && found {
		if oldCmd == nil || oldCmd.Kind != "iso-import" || oldCmd.Media == nil ||
			oldCmd.Media.StorageID != storageID || oldCmd.Media.Name != name ||
			(wantSHA != "" && !strings.EqualFold(oldCmd.Media.SHA256, wantSHA)) {
			fail(w, http.StatusConflict, agent.ErrClusterCommandConflict.Error())
			return
		}
		reply(w, http.StatusOK, agent.ClusterOperation{
			OperationID: op.OperationID,
			Kind:        op.Kind,
			Status:      op.Status,
			Error:       op.Error,
		})
		return
	}
	cmd, status, err := agent.StageAndPublishLocalMedia(r.Context(), a.store, agent.LocalMediaUploadParams{
		RequestID:      reqID,
		MediaID:        derivedResourceID("media", reqID),
		StorageID:      storageID,
		Name:           name,
		ExpectedSHA256: wantSHA,
	}, r.ContentLength, r.Body)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	op, replayed, err := agent.AdmitLocalHostCommand(r.Context(), a.store, cmd)
	if err != nil {
		writeClusterError(w, err)
		return
	}
	code := http.StatusAccepted
	if replayed {
		code = http.StatusOK
	}
	reply(w, code, op)
}

// memberDiscardReplay asks every other member, in replay-only mode, whether requestID was a
// discard of mediaID it made, and returns the first such answer to replay.
func memberDiscardReplay(ctx context.Context, st *agent.Store, membership protocol.ClusterMembership, mediaID, requestID string) ([]byte, bool) {
	var hosts []string
	for _, m := range membership.Members {
		if m.HostID != st.State.HostID && m.Status != "ejected" {
			hosts = append(hosts, m.HostID)
		}
	}
	answers := make([][]byte, len(hosts))
	var wg sync.WaitGroup
	for i, hostID := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := memberMediaDiscard(ctx, st, hostID, mediaID, requestID, true)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			if resp.StatusCode == http.StatusOK && err == nil {
				answers[i] = body
			}
		}()
	}
	wg.Wait()
	for _, body := range answers {
		if body != nil {
			return body, true
		}
	}
	return nil, false
}

// memberMediaDiscard asks the member that holds an import to discard it under requestID, or to
// replay the discard that request already made. With replayOnly it only looks the request up and
// discards nothing.
func memberMediaDiscard(ctx context.Context, st *agent.Store, hostID, mediaID, requestID string, replayOnly bool) (*http.Response, error) {
	timeout := 30 * time.Second
	if replayOnly {
		// Lookups ask every member at once, inside one request's deadline.
		timeout = 10 * time.Second
	}
	body := map[string]any{"id": mediaID, "request_id": requestID}
	if replayOnly {
		body["replay_only"] = true
	}
	raw, _ := json.Marshal(body)
	hdr := http.Header{"Content-Type": []string{"application/json"}}
	return agent.PeerHostProxy(ctx, st, hostID, http.MethodPost, "media/discard", "", hdr, bytes.NewReader(raw), timeout)
}

func (s *Service) peerMediaDiscard(w http.ResponseWriter, r *http.Request) {
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	var body struct {
		ID         string `json:"id"`
		RequestID  string `json:"request_id,omitempty"`
		ReplayOnly bool   `json:"replay_only,omitempty"`
	}
	if !decodeLimit(w, r, 16<<10, &body) {
		return
	}
	if body.RequestID != "" && !validRequestID(body.RequestID) {
		fail(w, http.StatusBadRequest, "invalid request_id")
		return
	}
	if body.ReplayOnly {
		if res, ok, err := agent.MediaDiscardReplayed(a.store, body.RequestID, body.ID); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
		} else if ok {
			reply(w, http.StatusOK, res)
		} else {
			fail(w, http.StatusNotFound, "no discard to replay")
		}
		return
	}
	res, status, err := agent.DiscardFailedMediaImport(r.Context(), a.store, body.ID, body.RequestID)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	reply(w, http.StatusOK, res)
}
