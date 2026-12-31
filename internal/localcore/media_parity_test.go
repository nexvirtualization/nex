// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func makeTestISO(valid bool) ([]byte, string) {
	data := make([]byte, 48*1024)
	if valid {
		copy(data[32769:32774], []byte("CD001"))
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:])
}

func callLocalRaw(s *Service, method, path string, body []byte, contentType, cookie, csrf, origin string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://core.test"+path, bytes.NewReader(body))
	r.TLS = &tls.ConnectionState{}
	r.ContentLength = int64(len(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	r.Header.Set("Origin", origin)
	r.Header.Set("X-CSRF-Token", csrf)
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: "__Host-nex_local_session", Value: cookie})
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func TestMediaParityAuthAndMemberRefusal(t *testing.T) {
	pc := newStorageParityCluster(t)

	if w := callLocal(pc.masterSvc, http.MethodGet, "/api/local/v1/cluster/media", nil, "", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated media list: got %d want 401", w.Code)
	}
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media/download", map[string]any{}, pc.masterCookie, pc.masterCSRF, "https://evil.test"); w.Code != http.StatusForbidden {
		t.Fatalf("bad origin download: got %d want 403", w.Code)
	}
	if w := callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/id-1", map[string]any{"request_id": "r1"}, pc.masterCookie, "bad-csrf", "https://core.test"); w.Code != http.StatusForbidden {
		t.Fatalf("bad csrf delete: got %d want 403", w.Code)
	}

	// A member rejects master-only routes with 409.
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/local/v1/cluster/media", nil},
		{http.MethodPost, "/api/local/v1/cluster/media/download", map[string]any{}},
		{http.MethodPost, "/api/local/v1/cluster/media?request_id=r1&storage_id=s1&name=a.iso", nil},
		{http.MethodDelete, "/api/local/v1/cluster/media/m1", map[string]any{"request_id": "r1"}},
	} {
		w := callLocal(pc.memberSvc, tc.method, tc.path, tc.body, pc.memberCookie, pc.memberCSRF, "https://core.test")
		if w.Code != http.StatusConflict {
			t.Fatalf("member %s %s: got %d want 409 (%s)", tc.method, tc.path, w.Code, w.Body)
		}
	}
}

func TestMediaParityUploadDownloadDiscardAndMemberForwarding(t *testing.T) {
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	pc := newStorageParityCluster(t)

	masterDir := filepath.Join(t.TempDir(), "master-iso-store")
	memberDir := filepath.Join(t.TempDir(), "member-iso-store")
	masterRepo := seedLocalStorage(t, pc.masterCfg.AgentStateDir, pc.clusterID, pc.masterHostID, "sr-master-iso", "master-iso", masterDir)
	memberRepo := seedLocalStorage(t, pc.memberCfg.AgentStateDir, pc.clusterID, pc.memberHostID, "sr-member-iso", "member-iso", memberDir)

	// The media list combines ISO storage from the master and member.
	w := callLocal(pc.masterSvc, http.MethodGet, "/api/local/v1/cluster/media", nil, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("GET cluster/media: %d %s", w.Code, w.Body)
	}
	var lib mediaLibraryResponse
	if err := json.Unmarshal(w.Body.Bytes(), &lib); err != nil {
		t.Fatal(err)
	}
	if !lib.MemberStorageListed || len(lib.MemberErrors) != 0 {
		t.Fatalf("expected member_storage_listed=true: %+v", lib)
	}
	if !slices.ContainsFunc(lib.Storage, func(s agent.LocalMediaStorage) bool { return s.ID == masterRepo.ID && s.HostID == pc.masterHostID }) {
		t.Fatalf("missing master ISO storage: %+v", lib.Storage)
	}
	if !slices.ContainsFunc(lib.Storage, func(s agent.LocalMediaStorage) bool { return s.ID == memberRepo.ID && s.HostID == pc.memberHostID }) {
		t.Fatalf("missing member ISO storage: %+v", lib.Storage)
	}

	for _, bad := range []map[string]any{
		{"request_id": "dl-bad-name", "storage_id": masterRepo.ID, "name": "not-an-iso.img", "url": "https://downloads.example.org/a.iso"},
		{"request_id": "bad id!", "storage_id": masterRepo.ID, "name": "a.iso", "url": "https://downloads.example.org/a.iso"},
		{"request_id": "dl-bad-url", "storage_id": masterRepo.ID, "name": "a.iso", "url": "http://127.0.0.1/a.iso"},
		{"request_id": "dl-bad-sha", "storage_id": masterRepo.ID, "name": "a.iso", "url": "https://downloads.example.org/a.iso", "sha256": "xyz"},
	} {
		w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media/download", bad, pc.masterCookie, pc.masterCSRF, "https://core.test")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad download %+v: got %d want 400 (%s)", bad, w.Code, w.Body)
		}
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media/download", map[string]any{
		"request_id": "dl-missing-sr",
		"storage_id": "no-such-storage",
		"name":       "debian.iso",
		"url":        "https://downloads.example.org/debian.iso",
	}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusConflict {
		t.Fatalf("unknown storage download: got %d want 409 (%s)", w.Code, w.Body)
	}

	// Both routes accept exact replays. Changing the master's request must conflict.
	dlMaster := map[string]any{
		"request_id": "dl-master-01",
		"storage_id": masterRepo.ID,
		"name":       "debian-13.iso",
		"url":        "https://downloads.example.org/debian-13.iso?token=secret",
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media/download", dlMaster, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("download master: got %d want 202 (%s)", w.Code, w.Body)
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media/download", dlMaster, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("download master replay: got %d want 200 (%s)", w.Code, w.Body)
	}
	dlMember := map[string]any{
		"request_id": "dl-member-01",
		"storage_id": memberRepo.ID,
		"name":       "fedora-41.iso",
		"url":        "https://downloads.example.org/fedora-41.iso?token=secret",
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media/download", dlMember, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("download member: got %d want 202 (%s)", w.Code, w.Body)
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media/download", dlMember, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("download member replay: got %d want 200 (%s)", w.Code, w.Body)
	}

	// Verify both pending imports appear in GET /api/local/v1/cluster/media with URL cleared.
	w = callLocal(pc.masterSvc, http.MethodGet, "/api/local/v1/cluster/media", nil, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("GET media after downloads: %d %s", w.Code, w.Body)
	}
	lib = mediaLibraryResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &lib); err != nil {
		t.Fatal(err)
	}
	importMediaID := map[string]string{}
	for _, opID := range []string{"dl-master-01", "dl-member-01"} {
		idx := slices.IndexFunc(lib.Imports, func(i agent.LocalMediaImport) bool { return i.OperationID == opID })
		if idx < 0 {
			t.Fatalf("missing pending import %s: %+v", opID, lib.Imports)
		}
		if lib.Imports[idx].Media.URL != "" {
			t.Fatalf("import %s leaked URL %q", opID, lib.Imports[idx].Media.URL)
		}
		importMediaID[opID] = lib.Imports[idx].Media.ID
		// Deleting a still-running (pending) import must return 409.
		w = callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+lib.Imports[idx].Media.ID, map[string]any{
			"request_id": "del-pending-" + opID, "action": "discard",
		}, pc.masterCookie, pc.masterCSRF, "https://core.test")
		if w.Code != http.StatusConflict {
			t.Fatalf("delete pending import %s: got %d want 409 (%s)", opID, w.Code, w.Body)
		}
	}

	// media-discard-v1 allows immediate discard after each host journals failure.
	markJournalFailed(t, pc.masterCfg.AgentStateDir, "dl-master-01", "checksum mismatch")
	markJournalFailed(t, pc.memberCfg.AgentStateDir, "dl-member-01", "connection refused")

	for _, tc := range []struct {
		label string
		opID  string
	}{
		{"master", "dl-master-01"},
		{"member", "dl-member-01"},
	} {
		mediaID := importMediaID[tc.opID]
		w = callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+mediaID, map[string]any{
			"request_id": "discard-" + tc.opID, "action": "discard",
		}, pc.masterCookie, pc.masterCSRF, "https://core.test")
		if w.Code != http.StatusOK {
			t.Fatalf("discard %s failed import: got %d want 200 (%s)", tc.label, w.Code, w.Body)
		}
		var disc agent.MediaDiscardResult
		if err := json.Unmarshal(w.Body.Bytes(), &disc); err != nil || !disc.Deleted || disc.ID != mediaID || disc.OperationID != tc.opID {
			t.Fatalf("unexpected discard result (%s): %+v err=%v", tc.label, disc, err)
		}
		// Discarding again -> 404.
		w = callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+mediaID, map[string]any{
			"request_id": "discard-again-" + tc.opID, "action": "discard",
		}, pc.masterCookie, pc.masterCSRF, "https://core.test")
		if w.Code != http.StatusNotFound {
			t.Fatalf("second discard (%s): got %d want 404 (%s)", tc.label, w.Code, w.Body)
		}
	}
	// A new download of the same name shares the discarded import's file ID, yet is listed.
	again := map[string]any{"request_id": "dl-master-02", "storage_id": masterRepo.ID, "name": "debian-13.iso", "url": "https://downloads.example.org/debian-13.iso"}
	if w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media/download", again, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusAccepted {
		t.Fatalf("download after a discard: got %d want 202 (%s)", w.Code, w.Body)
	}
	lib = mediaLibraryResponse{}
	if err := json.Unmarshal(callLocal(pc.masterSvc, http.MethodGet, "/api/local/v1/cluster/media", nil, pc.masterCookie, pc.masterCSRF, "https://core.test").Body.Bytes(), &lib); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(lib.Imports, func(imp agent.LocalMediaImport) bool { return imp.OperationID == "dl-master-02" }) {
		t.Fatalf("a new import of a discarded ISO's file is hidden: %+v", lib.Imports)
	}

	validISO, validSHA := makeTestISO(true)
	invalidISO, _ := makeTestISO(false)

	// Unknown query parameter -> 400
	if w := callLocalRaw(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media?request_id=up-bad-q&storage_id="+masterRepo.ID+"&name=a.iso&extra=1", validISO, "application/octet-stream", pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown query param upload: got %d want 400 (%s)", w.Code, w.Body)
	}
	// Missing CD001 -> 400
	if w := callLocalRaw(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media?request_id=up-not-iso&storage_id="+masterRepo.ID+"&name=a.iso", invalidISO, "application/octet-stream", pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid ISO9660 upload: got %d want 400 (%s)", w.Code, w.Body)
	}
	// Wrong checksum -> 400
	if w := callLocalRaw(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media?request_id=up-bad-sha&storage_id="+masterRepo.ID+"&name=a.iso&sha256="+string(bytes.Repeat([]byte("0"), 64)), validISO, "application/octet-stream", pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("checksum mismatch upload: got %d want 400 (%s)", w.Code, w.Body)
	}

	// Once the master publishes the ISO, replay needs no upload body.
	upMasterURL := "/api/local/v1/cluster/media?request_id=up-master-01&storage_id=" + masterRepo.ID + "&name=custom-master.iso&sha256=" + validSHA
	w = callLocalRaw(pc.masterSvc, http.MethodPost, upMasterURL, validISO, "application/octet-stream", pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("upload master ISO: got %d want 202 (%s)", w.Code, w.Body)
	}
	masterMediaID := protocol.MediaIDForFile(masterRepo.ID, "nex/iso/custom-master.iso")
	if _, err := os.Stat(filepath.Join(masterDir, "nex/iso", "custom-master.iso")); err != nil {
		t.Fatalf("expected published ISO on master storage: %v", err)
	}
	// Replay same request_id returns 200 from journal without re-uploading.
	w = callLocalRaw(pc.masterSvc, http.MethodPost, upMasterURL, nil, "application/octet-stream", pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("upload master replay: got %d want 200 (%s)", w.Code, w.Body)
	}

	// A relayed upload must publish on the member's disk over mTLS and support replay.
	upMemberURL := "/api/local/v1/cluster/media?request_id=up-member-01&storage_id=" + memberRepo.ID + "&name=custom-member.iso&sha256=" + validSHA
	w = callLocalRaw(pc.masterSvc, http.MethodPost, upMemberURL, validISO, "application/octet-stream", pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("upload member ISO: got %d want 202 (%s)", w.Code, w.Body)
	}
	memberMediaID := protocol.MediaIDForFile(memberRepo.ID, "nex/iso/custom-member.iso")
	if _, err := os.Stat(filepath.Join(memberDir, "nex/iso", "custom-member.iso")); err != nil {
		t.Fatalf("expected published ISO on member storage: %v", err)
	}
	// Replay on member returns 200 from member journal.
	w = callLocalRaw(pc.masterSvc, http.MethodPost, upMemberURL, nil, "application/octet-stream", pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("upload member replay: got %d want 200 (%s)", w.Code, w.Body)
	}

	w = callLocal(pc.masterSvc, http.MethodGet, "/api/local/v1/cluster/media", nil, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("GET media after uploads: %d %s", w.Code, w.Body)
	}
	lib = mediaLibraryResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &lib); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(lib.Media, func(m agent.LocalMediaItem) bool {
		return m.ID == masterMediaID && m.HostID == pc.masterHostID && m.File == "nex/iso/custom-master.iso" && m.SizeBytes == int64(len(validISO))
	}) {
		t.Fatalf("missing master uploaded ISO in library: %+v", lib.Media)
	}
	if !slices.ContainsFunc(lib.Media, func(m agent.LocalMediaItem) bool {
		return m.ID == memberMediaID && m.HostID == pc.memberHostID && m.File == "nex/iso/custom-member.iso" && m.SizeBytes == int64(len(validISO))
	}) {
		t.Fatalf("missing member uploaded ISO in library: %+v", lib.Media)
	}

	delMaster := map[string]any{"request_id": "rm-master-01", "action": "remove"}
	w = callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+masterMediaID, delMaster, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("remove master ISO: got %d want 202 (%s)", w.Code, w.Body)
	}
	w = callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+masterMediaID, delMaster, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("remove master ISO replay: got %d want 200 (%s)", w.Code, w.Body)
	}
	delMember := map[string]any{"request_id": "rm-member-01", "action": "remove"}
	w = callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+memberMediaID, delMember, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("remove member ISO: got %d want 202 (%s)", w.Code, w.Body)
	}
	w = callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+memberMediaID, delMember, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("remove member ISO replay: got %d want 200 (%s)", w.Code, w.Body)
	}

	// Unknown media ID -> 404.
	w = callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/no-such-media", map[string]any{"request_id": "rm-missing", "action": "remove"}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusNotFound {
		t.Fatalf("remove unknown media: got %d want 404 (%s)", w.Code, w.Body)
	}
}

func markJournalFailed(t *testing.T, stateDir, opID, msg string) {
	t.Helper()
	handoffAgents.Lock()
	a, err := getHandoffAgent(stateDir)
	handoffAgents.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	_ = agent.RunOnStore(context.Background(), a.store, func(st *agent.Store) {
		e := st.State.Journal[opID]
		e.Status = "failed"
		e.Error = msg
		e.ObservedAt = time.Now().UTC()
		st.State.Journal[opID] = e
		_ = st.Save()
	})
}

var _ = protocol.Media{}

// A retried host-local upload keeps the path its first attempt chose: when Core stopped after
// publishing the file but before recording the API operation, the retry must replay the same
// iso-import rather than pick a suffixed path because its own file is already there.
func TestHostLocalUploadRetryKeepsItsPath(t *testing.T) {
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	pc := newStorageParityCluster(t)
	dir := filepath.Join(t.TempDir(), "iso-store")
	repo := seedLocalStorage(t, pc.masterCfg.AgentStateDir, pc.clusterID, pc.masterHostID, "sr-retry", "retry", dir)
	body := make([]byte, 40<<10)
	copy(body[32769:], "CD001")
	handoffAgents.Lock()
	a, err := getHandoffAgent(pc.masterCfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	st := a.store
	params := agent.LocalMediaUploadParams{RequestID: "up-retry-01", MediaID: "up-retry-01", StorageID: repo.ID, Name: "retry.iso"}
	first, status, err := agent.StageAndPublishLocalMedia(context.Background(), st, params, int64(len(body)), bytes.NewReader(body))
	if err != nil || status != http.StatusOK {
		t.Fatalf("first upload: %d %v", status, err)
	}
	again, status, err := agent.StageAndPublishLocalMedia(context.Background(), st, params, int64(len(body)), bytes.NewReader(body))
	if err != nil || status != http.StatusOK || again.Media.File != first.Media.File || again.Media.ID != first.Media.ID {
		t.Fatalf("retry changed the import: %d %v first=%+v again=%+v", status, err, first.Media, again.Media)
	}
}

// A retried download keeps the path its request chose even after that name's first holder is gone:
// the member replays the same import instead of refusing a changed one.
func TestMemberDownloadRetryKeepsItsPath(t *testing.T) {
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	pc := newStorageParityCluster(t)
	memberRepo := seedLocalStorage(t, pc.memberCfg.AgentStateDir, pc.clusterID, pc.memberHostID, "sr-member-retry", "member-retry", filepath.Join(t.TempDir(), "member-iso-store"))
	download := func(requestID string, want int) {
		t.Helper()
		body := map[string]any{"request_id": requestID, "storage_id": memberRepo.ID, "name": "same.iso", "url": "https://downloads.example.org/same.iso"}
		if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media/download", body, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != want {
			t.Fatalf("download %s: got %d want %d (%s)", requestID, w.Code, want, w.Body)
		}
	}
	library := func() mediaLibraryResponse {
		t.Helper()
		var lib mediaLibraryResponse
		if err := json.Unmarshal(callLocal(pc.masterSvc, http.MethodGet, "/api/local/v1/cluster/media", nil, pc.masterCookie, pc.masterCSRF, "https://core.test").Body.Bytes(), &lib); err != nil {
			t.Fatal(err)
		}
		return lib
	}
	download("dl-first", http.StatusAccepted)
	download("dl-second", http.StatusAccepted)
	lib := library()
	first := slices.IndexFunc(lib.Imports, func(imp agent.LocalMediaImport) bool { return imp.OperationID == "dl-first" })
	second := slices.IndexFunc(lib.Imports, func(imp agent.LocalMediaImport) bool { return imp.OperationID == "dl-second" })
	if first < 0 || second < 0 || lib.Imports[first].Media.File == lib.Imports[second].Media.File {
		t.Fatalf("the second download did not take its own path: %+v", lib.Imports)
	}
	markJournalFailed(t, pc.memberCfg.AgentStateDir, "dl-first", "connection refused")
	if w := callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+lib.Imports[first].Media.ID, map[string]any{"request_id": "discard-first", "action": "discard"}, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusOK {
		t.Fatalf("discard the first download: got %d (%s)", w.Code, w.Body)
	}
	download("dl-second", http.StatusOK)
}

// A discard of a failed import never becomes the removal of a published ISO that shares its file
// ID: the failed import is discarded and the file stays.
func TestHostLocalDiscardNeverRemovesAPublishedISO(t *testing.T) {
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	pc := newStorageParityCluster(t)
	dir := filepath.Join(t.TempDir(), "iso-store")
	repo := seedLocalStorage(t, pc.masterCfg.AgentStateDir, pc.clusterID, pc.masterHostID, "sr-discard", "discard", dir)
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media/download", map[string]any{
		"request_id": "dl-failed", "storage_id": repo.ID, "name": "x.iso", "url": "https://downloads.example.org/x.iso",
	}, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusAccepted {
		t.Fatalf("download: got %d (%s)", w.Code, w.Body)
	}
	markJournalFailed(t, pc.masterCfg.AgentStateDir, "dl-failed", "connection refused")
	// A valid ISO appears at the failed import's path, so both share the file's ID.
	path := filepath.Join(dir, "nex", "iso", "x.iso")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, 40<<10)
	copy(body[32769:], "CD001")
	if err := os.WriteFile(path, body, 0644); err != nil {
		t.Fatal(err)
	}
	id := protocol.MediaIDForFile(repo.ID, "nex/iso/x.iso")
	w := callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+id, map[string]any{"request_id": "discard-x", "action": "discard"}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	var disc agent.MediaDiscardResult
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &disc) != nil || !disc.Deleted || disc.OperationID != "dl-failed" {
		t.Fatalf("delete with a failed import listed: got %d (%s), want its discard", w.Code, w.Body)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the published ISO was removed: %v", err)
	}
	// A retry of that discard, its response lost, is answered as the discard it was.
	if w := callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+id, map[string]any{"request_id": "discard-x", "action": "discard"}, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusOK {
		t.Fatalf("retried discard: got %d (%s), want its replay", w.Code, w.Body)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a retried discard removed the published ISO: %v", err)
	}
	// A discard whose record no host still holds (its host ejected, say) finds nothing to discard;
	// it never falls through to removing the file.
	if w := callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+id, map[string]any{"request_id": "discard-unknown", "action": "discard"}, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusNotFound {
		t.Fatalf("discard with nothing to discard: got %d (%s), want 404", w.Code, w.Body)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a discard removed the published ISO: %v", err)
	}
	for _, action := range []string{"", "bogus"} {
		if w := callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+id, map[string]any{"request_id": "discard-new", "action": action}, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusBadRequest {
			t.Fatalf("action %q: got %d (%s), want 400", action, w.Code, w.Body)
		}
	}
	// The discard's request ID cannot be reused to remove the file.
	if w := callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+id, map[string]any{"request_id": "discard-x", "action": "remove"}, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusConflict {
		t.Fatalf("removal under a discard's request ID: got %d (%s), want 409", w.Code, w.Body)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a removal under a discard's request ID removed the ISO: %v", err)
	}
}

// A member keeps the record of a discard it made. When its answer to the master was lost, a retry
// of that request is replayed by the member rather than removing a published ISO sharing the file.
func TestRetriedMemberDiscardNeverRemovesAPublishedISO(t *testing.T) {
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	pc := newStorageParityCluster(t)
	dir := filepath.Join(t.TempDir(), "member-iso-store")
	repo := seedLocalStorage(t, pc.memberCfg.AgentStateDir, pc.clusterID, pc.memberHostID, "sr-member-discard", "member-discard", dir)
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media/download", map[string]any{
		"request_id": "dl-member-failed", "storage_id": repo.ID, "name": "y.iso", "url": "https://downloads.example.org/y.iso",
	}, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusAccepted {
		t.Fatalf("download: got %d (%s)", w.Code, w.Body)
	}
	markJournalFailed(t, pc.memberCfg.AgentStateDir, "dl-member-failed", "connection refused")
	path := filepath.Join(dir, "nex", "iso", "y.iso")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, 40<<10)
	copy(body[32769:], "CD001")
	if err := os.WriteFile(path, body, 0644); err != nil {
		t.Fatal(err)
	}
	id := protocol.MediaIDForFile(repo.ID, "nex/iso/y.iso")
	// The member discards under the request; the master never hears back.
	handoffAgents.Lock()
	member, err := getHandoffAgent(pc.memberCfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := agent.DiscardFailedMediaImport(context.Background(), member.store, id, "discard-y"); err != nil {
		t.Fatal(err)
	}
	w := callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+id, map[string]any{"request_id": "discard-y", "action": "discard"}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	var disc agent.MediaDiscardResult
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &disc) != nil || disc.OperationID != "dl-member-failed" {
		t.Fatalf("retried member discard: got %d (%s), want its replay", w.Code, w.Body)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a retried member discard removed the published ISO: %v", err)
	}
	// The member's discard request ID cannot be reused to remove the file.
	if w := callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+id, map[string]any{"request_id": "discard-y", "action": "remove"}, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusConflict {
		t.Fatalf("removal under a member discard's request ID: got %d (%s), want 409", w.Code, w.Body)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a removal under a member discard's request ID removed the ISO: %v", err)
	}
}

// A discard record a host cannot read is not "nothing recorded": a retried discard is refused
// rather than discarding again.
func TestUnreadableDiscardRecordRefusesTheDiscard(t *testing.T) {
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	pc := newStorageParityCluster(t)
	dir := filepath.Join(t.TempDir(), "member-iso-store")
	repo := seedLocalStorage(t, pc.memberCfg.AgentStateDir, pc.clusterID, pc.memberHostID, "sr-member-corrupt", "member-corrupt", dir)
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media/download", map[string]any{
		"request_id": "dl-corrupt-failed", "storage_id": repo.ID, "name": "c.iso", "url": "https://downloads.example.org/c.iso",
	}, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusAccepted {
		t.Fatalf("download: got %d (%s)", w.Code, w.Body)
	}
	markJournalFailed(t, pc.memberCfg.AgentStateDir, "dl-corrupt-failed", "connection refused")
	path := filepath.Join(dir, "nex", "iso", "c.iso")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, 40<<10)
	copy(body[32769:], "CD001")
	if err := os.WriteFile(path, body, 0644); err != nil {
		t.Fatal(err)
	}
	id := protocol.MediaIDForFile(repo.ID, "nex/iso/c.iso")
	handoffAgents.Lock()
	member, err := getHandoffAgent(pc.memberCfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := agent.DiscardFailedMediaImport(context.Background(), member.store, id, "discard-c"); err != nil {
		t.Fatal(err)
	}
	refused := func() {
		t.Helper()
		if w := callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+id, map[string]any{"request_id": "discard-c", "action": "discard"}, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code < 500 {
			t.Fatalf("retried discard: got %d (%s), want it refused", w.Code, w.Body)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("the published ISO was removed: %v", err)
		}
	}
	corrupt := func(stateDir string) {
		t.Helper()
		record := filepath.Join(stateDir, "discarded-media-imports.json")
		if err := os.WriteFile(record, []byte("{not json"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(pc.memberCfg.AgentStateDir, "discarded-media-imports.json")); err != nil {
		t.Fatalf("the member kept no discard record: %v", err)
	}
	corrupt(pc.memberCfg.AgentStateDir)
	refused()
	corrupt(pc.masterCfg.AgentStateDir)
	refused()
}

// The check before removing a member's ISO only replays a discard; it never discards. A failed
// import the library no longer lists (over a day old) must not turn the removal into a discard.
func TestRemovingAMembersISOIgnoresAnUnlistedOldFailedImport(t *testing.T) {
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	pc := newStorageParityCluster(t)
	dir := filepath.Join(t.TempDir(), "member-iso-store")
	repo := seedLocalStorage(t, pc.memberCfg.AgentStateDir, pc.clusterID, pc.memberHostID, "sr-member-old", "member-old", dir)
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media/download", map[string]any{
		"request_id": "dl-old-failed", "storage_id": repo.ID, "name": "z.iso", "url": "https://downloads.example.org/z.iso",
	}, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusAccepted {
		t.Fatalf("download: got %d (%s)", w.Code, w.Body)
	}
	handoffAgents.Lock()
	member, err := getHandoffAgent(pc.memberCfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	_ = agent.RunOnStore(context.Background(), member.store, func(st *agent.Store) {
		e := st.State.Journal["dl-old-failed"]
		e.Status, e.Error, e.ObservedAt = "failed", "connection refused", time.Now().UTC().Add(-48*time.Hour)
		st.State.Journal["dl-old-failed"] = e
		_ = st.Save()
	})
	path := filepath.Join(dir, "nex", "iso", "z.iso")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, 40<<10)
	copy(body[32769:], "CD001")
	if err := os.WriteFile(path, body, 0644); err != nil {
		t.Fatal(err)
	}
	id := protocol.MediaIDForFile(repo.ID, "nex/iso/z.iso")
	w := callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+id, map[string]any{"request_id": "rm-z", "action": "remove"}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	var op agent.ClusterOperation
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &op) != nil || op.Kind != "media-remove" {
		t.Fatalf("removing the ISO: got %d (%s), want a queued media-remove", w.Code, w.Body)
	}
	// The removal's request ID, journaled on the member, cannot be reused for a discard.
	if w := callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+id, map[string]any{"request_id": "rm-z", "action": "discard"}, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusConflict {
		t.Fatalf("discard under a member removal's request ID: got %d (%s), want 409", w.Code, w.Body)
	}
}

// A member discard of an import that left no file, retried after its answer was lost, replays.
func TestRetriedMemberDiscardWithoutAFileReplays(t *testing.T) {
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	pc := newStorageParityCluster(t)
	repo := seedLocalStorage(t, pc.memberCfg.AgentStateDir, pc.clusterID, pc.memberHostID, "sr-member-nofile", "member-nofile", filepath.Join(t.TempDir(), "member-iso-store"))
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/media/download", map[string]any{
		"request_id": "dl-nofile", "storage_id": repo.ID, "name": "w.iso", "url": "https://downloads.example.org/w.iso",
	}, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusAccepted {
		t.Fatalf("download: got %d (%s)", w.Code, w.Body)
	}
	markJournalFailed(t, pc.memberCfg.AgentStateDir, "dl-nofile", "connection refused")
	id := protocol.MediaIDForFile(repo.ID, "nex/iso/w.iso")
	handoffAgents.Lock()
	member, err := getHandoffAgent(pc.memberCfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := agent.DiscardFailedMediaImport(context.Background(), member.store, id, "discard-w"); err != nil {
		t.Fatal(err)
	}
	w := callLocal(pc.masterSvc, http.MethodDelete, "/api/local/v1/cluster/media/"+id, map[string]any{"request_id": "discard-w", "action": "discard"}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	var disc agent.MediaDiscardResult
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &disc) != nil || disc.OperationID != "dl-nofile" {
		t.Fatalf("retried member discard: got %d (%s), want its replay", w.Code, w.Body)
	}
}
