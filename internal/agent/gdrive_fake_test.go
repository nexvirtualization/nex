// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const (
	fakeDriveSecret = "fake-client-secret"
	fakeDriveMyRoot = "my-drive-of-"

	fakeDriveNotFound     = `{"error":{"code":404,"message":"File not found: .","errors":[{"message":"File not found: .","domain":"global","reason":"notFound","location":"fileId","locationType":"parameter"}]}}`
	fakeDriveUsedID       = `{"error":{"code":409,"message":"A file already exists with the provided ID.","errors":[{"message":"A file already exists with the provided ID.","domain":"global","reason":"fileIdInUse"}]}}`
	fakeDriveDeletedID    = `{"error":{"code":400,"message":"Invalid Value","errors":[{"message":"Invalid Value","domain":"global","reason":"invalid","location":"fileId","locationType":"parameter"}]}}`
	fakeDriveUnauthorized = `{"error":{"code":401,"message":"Request had invalid authentication credentials.","errors":[{"message":"Invalid Credentials","domain":"global","reason":"authError","location":"Authorization","locationType":"header"}],"status":"UNAUTHENTICATED"}}`
	fakeDriveFull         = `{"error":{"code":403,"message":"The user's Drive storage quota has been exceeded.","errors":[{"message":"The user's Drive storage quota has been exceeded.","domain":"usageLimits","reason":"storageQuotaExceeded"}]}}`
	fakeDriveOff          = `{"error":{"code":403,"message":"Google Drive API has not been used in project example before or it is disabled.","errors":[{"message":"Google Drive API has not been used in project example before or it is disabled.","domain":"usageLimits","reason":"accessNotConfigured","extendedHelp":"https://console.developers.google.com"}],"status":"PERMISSION_DENIED"}}`
	// Not measured: the message other Drive programs report for the daily upload limit.
	fakeDriveDailyLimit = `{"error":{"code":403,"message":"User rate limit exceeded.","errors":[{"message":"User rate limit exceeded.","domain":"usageLimits","reason":"userRateLimitExceeded"}]}}`
	// Google's published examples.
	fakeDriveAbusive     = `{"error":{"code":403,"message":"This file has been identified as malware or spam and cannot be downloaded.","errors":[{"message":"This file has been identified as malware or spam and cannot be downloaded.","domain":"global","reason":"cannotDownloadAbusiveFile"}]}}`
	fakeDriveUserRate    = `{"error":{"code":403,"message":"User Rate Limit Exceeded","errors":[{"message":"User Rate Limit Exceeded","domain":"usageLimits","reason":"userRateLimitExceeded"}]}}`
	fakeDriveTooMany     = `{"error":{"code":429,"message":"Rate Limit Exceeded","errors":[{"message":"Rate Limit Exceeded","domain":"usageLimits","reason":"rateLimitExceeded"}]}}`
	fakeDriveSignInEnded = `{"error":"invalid_grant","error_description":"Token has been expired or revoked."}`
)

type fakeDriveFile struct {
	driveFile
	owner      string
	sharedWith []string
	content    []byte
	goneAt     time.Time // zero while it exists
	flagged    bool      // Google takes it for malware
	// Until listAt a listing shows the file as it was: listed, or not at all when nil.
	listed *driveFile
	listAt time.Time
}

type fakeDriveSession struct {
	account string
	file    driveFile
	size    int64
	kept    []byte
	done    bool
}

// fakeDriveFault makes one kind of request misbehave.
type fakeDriveFault struct {
	on        string // an operation from fakeDriveOperation
	file      string // only for the file of this name; empty is any
	skip      int    // let this many through first
	times     int    // how often it happens; 0 is always
	status    int    // answer with this status and body instead of doing the work
	body      string
	header    map[string]string // with status
	lostReply bool              // do the work, then close the connection
	drop      bool              // close the connection after dropAfter bytes of a chunk or download
	dropAfter int64
	keep      int // acknowledge only this prefix of a chunk
	before    func()
}

// fakeDrive is Google's token and Drive service with the behaviour measured for it.
// It is not evidence for the real service.
// Time is virtual: a client's wait returns at once and moves the clock.
type fakeDrive struct {
	server *httptest.Server

	clockMu sync.Mutex
	offset  time.Duration
	skew    time.Duration // how far this host's clock is from Google's
	waits   []time.Duration

	mu         sync.Mutex
	next       int
	files      map[string]*fakeDriveFile
	issued     map[string]bool
	sessions   map[string]*fakeDriveSession
	refresh    map[string]string // refresh token to account
	apps       map[string]string // refresh token to the Google app it was made for, when from a code
	codes      map[string]*fakeDriveCode
	secrets    []string          // everything a sign-in must keep to itself
	access     map[string]string // access token to account
	expires    map[string]time.Time
	faults     []*fakeDriveFault
	requests   []string // "operation id", or "list query"
	received   int64    // bytes of file content that reached the service
	limit      int64    // account storage; 0 is unlimited
	otherUsage int64    // storage used outside the fake's files
	dailyLimit map[string]bool
	listDelay  time.Duration
	childDelay time.Duration // how long files in a deleted folder can still be read and listed
	incomplete bool          // listings say they are incomplete
	pageSize   int
	noChecksum bool
	forgetful  bool   // a finished upload session is unknown at once
	scope      string // what the user allows
	noRefresh  bool   // a code gives no refresh token
}

// fakeDriveCode is what Google remembers about a one-time code.
type fakeDriveCode struct {
	account, client, challenge string
}

func newFakeDrive(t *testing.T) *fakeDrive {
	t.Helper()
	f := &fakeDrive{files: map[string]*fakeDriveFile{}, issued: map[string]bool{}, sessions: map[string]*fakeDriveSession{},
		refresh: map[string]string{}, access: map[string]string{}, expires: map[string]time.Time{}, dailyLimit: map[string]bool{},
		apps: map[string]string{}, codes: map[string]*fakeDriveCode{}, scope: "https://www.googleapis.com/auth/drive"}
	f.server = httptest.NewUnstartedServer(f)
	f.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.server.StartTLS()
	roots := x509.NewCertPool()
	roots.AddCert(f.server.Certificate())
	previous := driveEnv
	driveEnv = driveEnvironment{
		tokenURL: f.server.URL + "/token", apiURL: f.server.URL + "/drive/v3", uploadURL: f.server.URL + "/upload/drive/v3",
		tls: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, now: f.hostNow, sleep: f.sleep, refreshLimit: time.Minute,
	}
	forget := func() {
		driveClientsMu.Lock()
		defer driveClientsMu.Unlock()
		clear(driveClients)
		driveUploadLimits.Clear()
		driveRecent.Clear()
		driveWaits.Clear()
	}
	forget()
	t.Cleanup(func() {
		driveEnv = previous
		forget()
		f.server.Close()
	})
	return f
}

func (f *fakeDrive) now() time.Time {
	f.clockMu.Lock()
	defer f.clockMu.Unlock()
	return time.Now().Add(f.offset)
}

func (f *fakeDrive) hostNow() time.Time {
	f.clockMu.Lock()
	defer f.clockMu.Unlock()
	return time.Now().Add(f.offset + f.skew)
}

func (f *fakeDrive) advance(d time.Duration) {
	f.clockMu.Lock()
	defer f.clockMu.Unlock()
	f.offset += d
}

func (f *fakeDrive) sleep(ctx context.Context, d time.Duration) error {
	f.clockMu.Lock()
	defer f.clockMu.Unlock()
	f.offset += d
	f.waits = append(f.waits, d)
	return ctx.Err()
}

func (f *fakeDrive) inject(faults ...*fakeDriveFault) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.faults = faults
}

// count is how many requests of one operation arrived.
func (f *fakeDrive) count(operation string) (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, request := range f.requests {
		if name, _, _ := strings.Cut(request, " "); name == operation {
			n++
		}
	}
	return n
}

// named reports whether any request so far used this file ID.
func (f *fakeDrive) named(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.requests, func(request string) bool { return strings.HasSuffix(request, " "+id) })
}

// signIn returns a credential for an account, as a finished sign-in leaves it.
func (f *fakeDrive) signIn(account string) driveCredential {
	f.mu.Lock()
	defer f.mu.Unlock()
	token := "refresh-token-of-" + account
	f.refresh[token] = account
	return driveCredential{Type: "authorized_user", ClientID: "fake-client", ClientSecret: fakeDriveSecret, RefreshToken: token}
}

// approve is the user approving Nex on Google's page, and answers what the return page receives.
func (f *fakeDrive) approve(t *testing.T, address, account string) protocol.BackupSignInAnswer {
	t.Helper()
	page, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	q := page.Query()
	if page.Scheme+"://"+page.Host+page.Path != "https://accounts.google.com/o/oauth2/v2/auth" || q.Get("redirect_uri") != "https://nexvirtualization.com/google/" ||
		q.Get("response_type") != "code" || q.Get("scope") != "https://www.googleapis.com/auth/drive" || q.Get("client_id") == "" || q.Get("state") == "" {
		t.Fatalf("Google would refuse this address: %s", address)
	}
	if q.Get("access_type") != "offline" || q.Get("prompt") != "consent select_account" {
		t.Fatalf("the same app gets no refresh token from this address: %s", address)
	}
	if q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 {
		t.Fatalf("no PKCE challenge in %s", address)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	code := fmt.Sprintf("4/fake-code-%06d", f.next)
	f.codes[code] = &fakeDriveCode{account: account, client: q.Get("client_id"), challenge: q.Get("code_challenge")}
	return protocol.BackupSignInAnswer{Code: code, State: q.Get("state")}
}

// add puts a file in an account's Drive without the client.
func (f *fakeDrive) add(owner string, file driveFile, content []byte, sharedWith ...string) driveFile {
	f.mu.Lock()
	defer f.mu.Unlock()
	if file.ID == "" {
		file.ID = f.newID()
	}
	if len(file.Parents) == 0 {
		file.Parents = []string{fakeDriveMyRoot + owner}
	}
	return f.put(owner, file, content, sharedWith...)
}

// newRepository gives account-1 a Nex root folder and returns a handle on it.
func (f *fakeDrive) newRepository(t *testing.T) (*driveClient, *driveRoot) {
	t.Helper()
	c := driveClientFor("account-1", f.signIn("account-1"))
	folder := f.add("account-1", driveFile{Name: "Nex Backups", MimeType: driveFolderType, Properties: map[string]string{driveRootProperty: "1"}}, nil)
	return c, c.root(folder.ID)
}

func (f *fakeDrive) newID() string {
	f.next++
	id := fmt.Sprintf("fake-id-%06d", f.next)
	f.issued[id] = true
	return id
}

func (f *fakeDrive) put(owner string, file driveFile, content []byte, sharedWith ...string) driveFile {
	now := f.now()
	file.Created, file.Modified = now, now
	if file.MimeType == "" {
		file.MimeType = "application/octet-stream"
	}
	file.Properties = maps.Clone(file.Properties)
	stored := &fakeDriveFile{driveFile: file, owner: owner, content: content, sharedWith: sharedWith, listAt: now.Add(f.listDelay)}
	if parent := f.files[file.Parents[0]]; parent != nil {
		stored.goneAt = parent.goneAt // not zero: the folder is being deleted
	}
	f.files[file.ID] = stored
	return stored.view(owner)
}

// change edits a file and keeps showing its old state in listings for the listing delay.
func (f *fakeDrive) change(file *fakeDriveFile, edit func()) {
	now := f.now()
	if !now.Before(file.listAt) {
		old := file.driveFile
		old.Properties = maps.Clone(old.Properties)
		file.listed = &old
	}
	edit()
	file.Modified, file.listAt = now, now.Add(f.listDelay)
}

func (f *fakeDrive) remove(file *fakeDriveFile) {
	f.removeAfter(file, 0)
}

func (f *fakeDrive) removeAfter(file *fakeDriveFile, delay time.Duration) {
	f.change(file, func() { file.goneAt = f.now().Add(delay) })
	file.listAt = file.listAt.Add(delay)
	for _, child := range f.files {
		if child.goneAt.IsZero() && slices.Contains(child.Parents, file.ID) {
			f.removeAfter(child, f.childDelay)
		}
	}
}

func (f *fakeDrive) gone(file *fakeDriveFile) bool {
	return !file.goneAt.IsZero() && !f.now().Before(file.goneAt)
}

func (f *fakeDrive) usage(account string) int64 {
	used := f.otherUsage
	for _, file := range f.files {
		if file.owner == account && !f.gone(file) {
			used += int64(len(file.content))
		}
	}
	return used
}

// view is the file as an account sees it.
func (s *fakeDriveFile) view(account string) driveFile {
	v := s.driveFile
	v.OwnedByMe = s.owner == account
	v.Properties = maps.Clone(v.Properties)
	if s.MimeType != driveFolderType {
		v.Size, v.SHA256 = int64(len(s.content)), sha256Hex(s.content)
	}
	return v
}

func (s *fakeDriveFile) visibleTo(account string) bool {
	return s.owner == account || slices.Contains(s.sharedWith, account)
}

// fakeDriveOperation names a request and the file, session or search it is about.
func fakeDriveOperation(r *http.Request) (operation, id string) {
	path := r.URL.Path
	switch {
	case path == "/token":
		return "token", ""
	case path == "/drive/v3/about":
		return "about", ""
	case path == "/drive/v3/files/generateIds":
		return "generateIds", ""
	case path == "/upload/drive/v3/files" && r.Method == http.MethodPost:
		return "start", ""
	case path == "/upload/drive/v3/files" && r.Method == http.MethodPut:
		if strings.HasPrefix(r.Header.Get("Content-Range"), "bytes */") {
			return "status", r.URL.Query().Get("upload_id")
		}
		return "chunk", r.URL.Query().Get("upload_id")
	case path == "/drive/v3/files" && r.Method == http.MethodGet:
		return "list", r.URL.Query().Get("q")
	case path == "/drive/v3/files" && r.Method == http.MethodPost:
		return "create", ""
	case strings.HasPrefix(path, "/drive/v3/files/"):
		id = strings.TrimPrefix(path, "/drive/v3/files/")
		switch {
		case r.Method == http.MethodGet && r.URL.Query().Get("alt") == "media":
			return "download", id
		case r.Method == http.MethodGet:
			return "get", id
		case r.Method == http.MethodPatch:
			return "rename", id
		case r.Method == http.MethodDelete:
			return "delete", id
		}
	}
	return "other", ""
}

func (f *fakeDrive) fault(operation, id string) *fakeDriveFault {
	for _, fault := range f.faults {
		if fault.on != operation || fault.times < 0 || fault.file != "" && (f.files[id] == nil || f.files[id].Name != fault.file) {
			continue
		}
		if fault.skip > 0 {
			fault.skip--
			continue
		}
		if fault.times > 0 {
			if fault.times--; fault.times == 0 {
				fault.times = -1
			}
		}
		return fault
	}
	return nil
}

func (f *fakeDrive) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	operation, id := fakeDriveOperation(r)
	f.mu.Lock()
	f.requests = append(f.requests, operation+" "+id)
	fault := f.fault(operation, id)
	f.mu.Unlock()
	if fault == nil {
		fault = &fakeDriveFault{}
	}
	if fault.before != nil {
		fault.before()
	}
	if fault.drop && operation != "download" {
		n, _ := io.CopyN(io.Discard, r.Body, fault.dropAfter)
		f.mu.Lock()
		f.received += n
		f.mu.Unlock()
		panic(http.ErrAbortHandler)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		panic(http.ErrAbortHandler)
	}
	reply := httptest.NewRecorder()
	f.mu.Lock()
	if operation == "chunk" {
		f.received += int64(len(body))
		if fault.keep > 0 {
			body = body[:min(fault.keep, len(body))]
		}
	}
	if fault.status != 0 {
		for name, value := range fault.header {
			reply.Header().Set(name, value)
		}
		fakeDriveReply(reply, fault.status, fault.body)
	} else {
		f.serve(reply, r, operation, id, body)
	}
	f.mu.Unlock()
	if fault.lostReply {
		panic(http.ErrAbortHandler)
	}
	maps.Copy(w.Header(), reply.Header())
	w.Header().Set("Date", f.now().UTC().Format(http.TimeFormat))
	w.WriteHeader(reply.Code)
	if fault.drop {
		_, _ = w.Write(reply.Body.Bytes()[:fault.dropAfter])
		_ = http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	}
	_, _ = w.Write(reply.Body.Bytes())
}

func fakeDriveReply(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	if !strings.HasPrefix(body, "{") {
		w.Header().Set("Content-Type", "text/plain")
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (f *fakeDrive) serve(w http.ResponseWriter, r *http.Request, operation, id string, body []byte) {
	query := r.URL.Query()
	switch operation {
	case "other":
		fakeDriveReply(w, http.StatusNotFound, "Not Found")
		return
	case "token":
		f.serveToken(w, body)
		return
	case "chunk", "status":
		// Google does not check the access token here.
		f.serveUpload(w, r, id, operation == "status", body)
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	account := f.access[token]
	if account == "" || !f.now().Before(f.expires[token]) {
		fakeDriveReply(w, http.StatusUnauthorized, fakeDriveUnauthorized)
		return
	}
	switch operation {
	case "about":
		quota := map[string]string{"usage": strconv.FormatInt(f.usage(account), 10)}
		if f.limit > 0 {
			quota["limit"] = strconv.FormatInt(f.limit, 10)
		}
		fakeDriveJSON(w, map[string]any{"user": map[string]string{"permissionId": account, "emailAddress": account + "@example.com"}, "storageQuota": quota})
		return
	case "generateIds":
		n, _ := strconv.Atoi(query.Get("count"))
		ids := make([]string, n)
		for i := range ids {
			ids[i] = f.newID()
		}
		fakeDriveJSON(w, map[string]any{"ids": ids})
		return
	case "list":
		f.serveList(w, account, query)
		return
	case "create", "start":
		var file driveFile
		if json.Unmarshal(body, &fakeDriveWire{&file}) != nil || !f.issued[file.ID] {
			fakeDriveReply(w, http.StatusBadRequest, fakeDriveDeletedID)
			return
		}
		if len(file.Parents) == 0 {
			file.Parents = []string{fakeDriveMyRoot + account}
		}
		parent := f.files[file.Parents[0]]
		if file.Parents[0] != fakeDriveMyRoot+account && (parent == nil || f.gone(parent) || !parent.visibleTo(account)) {
			fakeDriveReply(w, http.StatusNotFound, fakeDriveNotFound)
			return
		}
		if operation == "start" {
			f.serveStart(w, r, account, file)
			return
		}
		if !f.idFree(w, file.ID) {
			return
		}
		fakeDriveJSON(w, f.fields(f.put(account, file, nil), query.Get("fields")))
		return
	}
	file := f.files[id]
	if file == nil || f.gone(file) || !file.visibleTo(account) {
		fakeDriveReply(w, http.StatusNotFound, fakeDriveNotFound)
		return
	}
	switch operation {
	case "get":
		fakeDriveJSON(w, f.fields(file.view(account), query.Get("fields")))
	case "download":
		if file.flagged && query.Get("acknowledgeAbuse") != "true" {
			fakeDriveReply(w, http.StatusForbidden, fakeDriveAbusive)
			return
		}
		content, status := file.content, http.StatusOK
		if value := r.Header.Get("Range"); value != "" {
			first, last, _ := strings.Cut(strings.TrimPrefix(value, "bytes="), "-")
			start, _ := strconv.Atoi(first)
			end, _ := strconv.Atoi(last)
			if start >= len(content) {
				fakeDriveReply(w, http.StatusRequestedRangeNotSatisfiable, "")
				return
			}
			end = min(end+1, len(content))
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end-1, len(content)))
			content, status = content[start:end], http.StatusPartialContent
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		w.WriteHeader(status)
		_, _ = w.Write(content)
	case "rename":
		var edit driveFile
		if json.Unmarshal(body, &fakeDriveWire{&edit}) != nil {
			fakeDriveReply(w, http.StatusBadRequest, "")
			return
		}
		f.change(file, func() {
			if edit.Name != "" {
				file.Name = edit.Name
			}
		})
		fakeDriveJSON(w, f.fields(file.view(account), query.Get("fields")))
	case "delete":
		if file.owner != account {
			fakeDriveReply(w, http.StatusForbidden, `{"error":{"code":403,"errors":[{"domain":"global","reason":"insufficientFilePermissions"}]}}`)
			return
		}
		f.remove(file)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (f *fakeDrive) serveToken(w http.ResponseWriter, body []byte) {
	form, _ := url.ParseQuery(string(body))
	if form.Get("grant_type") == "authorization_code" {
		f.serveCode(w, form)
		return
	}
	account := f.refresh[form.Get("refresh_token")]
	if app := f.apps[form.Get("refresh_token")]; app != "" && app != form.Get("client_id") {
		fakeDriveReply(w, http.StatusUnauthorized, `{"error":"unauthorized_client","error_description":"Unauthorized"}`)
		return
	}
	switch {
	case form.Get("grant_type") != "refresh_token":
		fakeDriveReply(w, http.StatusBadRequest, `{"error":"unsupported_grant_type"}`)
	case form.Get("client_secret") != fakeDriveSecret:
		fakeDriveReply(w, http.StatusUnauthorized, `{"error":"invalid_client","error_description":"Unauthorized"}`)
	case account == "":
		fakeDriveReply(w, http.StatusBadRequest, fakeDriveSignInEnded)
	default:
		f.next++
		token := fmt.Sprintf("access-token-%06d", f.next)
		f.access[token], f.expires[token] = account, f.now().Add(time.Hour)
		f.secrets = append(f.secrets, token)
		fakeDriveJSON(w, map[string]any{"access_token": token, "expires_in": 3599, "token_type": "Bearer", "scope": "https://www.googleapis.com/auth/drive"})
	}
}

// serveCode swaps a one-time code. A code works once, and only with the PKCE verifier of its address.
func (f *fakeDrive) serveCode(w http.ResponseWriter, form url.Values) {
	code := f.codes[form.Get("code")]
	f.secrets = append(f.secrets, form.Get("code"), form.Get("code_verifier"), form.Get("client_secret"))
	challenge := sha256.Sum256([]byte(form.Get("code_verifier")))
	switch {
	case form.Get("client_secret") != fakeDriveSecret:
		fakeDriveReply(w, http.StatusUnauthorized, `{"error":"invalid_client","error_description":"The provided client secret is invalid."}`)
	case form.Get("redirect_uri") != "https://nexvirtualization.com/google/":
		fakeDriveReply(w, http.StatusBadRequest, `{"error":"redirect_uri_mismatch","error_description":"Bad Request"}`)
	case code == nil || code.client != form.Get("client_id"):
		fakeDriveReply(w, http.StatusBadRequest, `{"error":"invalid_grant","error_description":"Malformed auth code."}`)
	case code.challenge != base64.RawURLEncoding.EncodeToString(challenge[:]):
		fakeDriveReply(w, http.StatusBadRequest, `{"error":"invalid_grant","error_description":"Invalid code verifier."}`)
	default:
		delete(f.codes, form.Get("code"))
		f.next++
		reply := map[string]any{"access_token": fmt.Sprintf("access-token-%06d", f.next), "expires_in": 3599, "token_type": "Bearer", "scope": f.scope}
		if !f.noRefresh {
			token := fmt.Sprintf("refresh-token-%06d", f.next)
			f.refresh[token], f.apps[token] = code.account, code.client
			f.secrets = append(f.secrets, token)
			reply["refresh_token"] = token
		}
		fakeDriveJSON(w, reply)
	}
}

// idFree answers for an ID that was used before.
func (f *fakeDrive) idFree(w http.ResponseWriter, id string) bool {
	file := f.files[id]
	if file == nil {
		return true
	}
	if f.gone(file) {
		fakeDriveReply(w, http.StatusBadRequest, fakeDriveDeletedID)
	} else {
		fakeDriveReply(w, http.StatusConflict, fakeDriveUsedID)
	}
	return false
}

func (f *fakeDrive) refuseUpload(w http.ResponseWriter, account string, size int64) bool {
	if f.dailyLimit[account] {
		fakeDriveReply(w, http.StatusForbidden, fakeDriveDailyLimit)
		return true
	}
	if size > 0 && f.limit > 0 && f.usage(account)+size > f.limit {
		fakeDriveReply(w, http.StatusForbidden, fakeDriveFull)
		return true
	}
	return false
}

// A used ID is accepted here; Google refuses it only when the upload finishes.
func (f *fakeDrive) serveStart(w http.ResponseWriter, r *http.Request, account string, file driveFile) {
	size, err := strconv.ParseInt(r.Header.Get("X-Upload-Content-Length"), 10, 64)
	if err != nil {
		fakeDriveReply(w, http.StatusBadRequest, "")
		return
	}
	if f.refuseUpload(w, account, size) {
		return
	}
	f.next++
	id := fmt.Sprintf("upload-session-%06d", f.next)
	f.sessions[id] = &fakeDriveSession{account: account, file: file, size: size}
	location := url.Values{"uploadType": {"resumable"}, "upload_id": {id}, "fields": {r.URL.Query().Get("fields")}}
	w.Header().Set("Location", f.server.URL+"/upload/drive/v3/files?"+location.Encode())
	w.WriteHeader(http.StatusOK)
}

var fakeDriveContentRange = regexp.MustCompile(`^bytes (\d+)-(\d+)/(\d+)$`)

func (f *fakeDrive) serveUpload(w http.ResponseWriter, r *http.Request, id string, status bool, body []byte) {
	session := f.sessions[id]
	if session == nil || session.done && f.forgetful {
		fakeDriveReply(w, http.StatusNotFound, "Not Found")
		return
	}
	finished := func() {
		fakeDriveJSON(w, f.fields(f.files[session.file.ID].view(session.account), r.URL.Query().Get("fields")))
	}
	if session.done {
		finished()
		return
	}
	if !status {
		if f.refuseUpload(w, session.account, session.size) {
			return
		}
		if session.size > 0 {
			match := fakeDriveContentRange.FindStringSubmatch(r.Header.Get("Content-Range"))
			if match == nil || match[1] != strconv.Itoa(len(session.kept)) || match[3] != strconv.FormatInt(session.size, 10) {
				fakeDriveReply(w, http.StatusBadRequest, "")
				return
			}
		}
		if end := int64(len(session.kept) + len(body)); end > session.size || end < session.size && len(body)%(256<<10) != 0 {
			fakeDriveReply(w, http.StatusBadRequest, "")
			return
		}
		session.kept = append(session.kept, body...)
		if int64(len(session.kept)) == session.size {
			if !f.idFree(w, session.file.ID) {
				return
			}
			f.put(session.account, session.file, session.kept)
			session.done = true
			finished()
			return
		}
	}
	if len(session.kept) > 0 {
		w.Header().Set("Range", fmt.Sprintf("bytes=0-%d", len(session.kept)-1))
	}
	w.WriteHeader(http.StatusPermanentRedirect)
}

func (f *fakeDrive) serveList(w http.ResponseWriter, account string, query url.Values) {
	match, err := parseFakeDriveQuery(query.Get("q"))
	if err != nil {
		fakeDriveReply(w, http.StatusBadRequest, `{"error":{"code":400,"errors":[{"domain":"global","reason":"invalid","location":"q"}]}}`)
		return
	}
	now := f.now()
	var found []driveFile
	for _, id := range slices.Sorted(maps.Keys(f.files)) {
		file := f.files[id]
		if !file.visibleTo(account) {
			continue
		}
		view := file.view(account)
		if now.Before(file.listAt) {
			if file.listed == nil {
				continue
			}
			view.Name, view.Parents, view.Properties, view.Trashed = file.listed.Name, file.listed.Parents, file.listed.Properties, file.listed.Trashed
		} else if f.gone(file) {
			continue
		}
		if match(view) {
			found = append(found, view)
		}
	}
	size, _ := strconv.Atoi(query.Get("pageSize"))
	if size == 0 {
		size = 100
	}
	if f.pageSize > 0 {
		size = min(size, f.pageSize)
	}
	start, _ := strconv.Atoi(query.Get("pageToken"))
	page := found[min(start, len(found)):min(start+size, len(found))]
	reply := map[string]any{}
	fields := query.Get("fields")
	outer, inner, _ := strings.Cut(strings.TrimSuffix(fields, ")"), "files(")
	if start+size < len(found) && strings.Contains(outer, "nextPageToken") {
		reply["nextPageToken"] = strconv.Itoa(start + size)
	}
	if strings.Contains(outer, "incompleteSearch") {
		reply["incompleteSearch"] = f.incomplete
	}
	files := make([]any, 0, len(page))
	for _, file := range page {
		files = append(files, f.fields(file, inner))
	}
	reply["files"] = files
	fakeDriveJSON(w, reply)
}

func fakeDriveJSON(w http.ResponseWriter, v any) {
	raw, _ := json.Marshal(v)
	fakeDriveReply(w, http.StatusOK, string(raw))
}

// fields answers only what was asked for, as Google does.
func (f *fakeDrive) fields(file driveFile, fields string) map[string]any {
	if fields == "" {
		fields = "id,name,mimeType"
	}
	all := map[string]any{"id": file.ID, "name": file.Name, "mimeType": file.MimeType, "parents": file.Parents, "ownedByMe": file.OwnedByMe,
		"trashed": file.Trashed, "createdTime": file.Created.UTC().Format(time.RFC3339Nano), "modifiedTime": file.Modified.UTC().Format(time.RFC3339Nano)}
	if len(file.Properties) > 0 {
		all["properties"] = file.Properties
	}
	if file.MimeType != driveFolderType {
		all["size"] = strconv.FormatInt(file.Size, 10)
		if !f.noChecksum {
			all["sha256Checksum"] = file.SHA256
		}
	}
	asked := map[string]any{}
	for _, name := range strings.Split(fields, ",") {
		if value, ok := all[name]; ok {
			asked[name] = value
		}
	}
	return asked
}

// fakeDriveWire reads the request body independently of the client's own encoding.
type fakeDriveWire struct{ file *driveFile }

func (w *fakeDriveWire) UnmarshalJSON(raw []byte) error {
	var v struct {
		ID         string            `json:"id"`
		Name       string            `json:"name"`
		MimeType   string            `json:"mimeType"`
		Parents    []string          `json:"parents"`
		Properties map[string]string `json:"properties"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	*w.file = driveFile{ID: v.ID, Name: v.Name, MimeType: v.MimeType, Parents: v.Parents, Properties: v.Properties}
	return nil
}

type fakeDriveMatch func(driveFile) bool

const fakeDriveQuoted = `'((?:[^'\\]|\\.)*)'`

var fakeDriveTerms = []struct {
	pattern *regexp.Regexp
	match   func(arg []string) fakeDriveMatch
}{
	{regexp.MustCompile(`^trashed\s*=\s*(true|false)`), func(arg []string) fakeDriveMatch {
		return func(f driveFile) bool { return f.Trashed == (arg[1] == "true") }
	}},
	{regexp.MustCompile(`^'me' in owners`), func([]string) fakeDriveMatch {
		return func(f driveFile) bool { return f.OwnedByMe }
	}},
	{regexp.MustCompile(`^` + fakeDriveQuoted + ` in parents`), func(arg []string) fakeDriveMatch {
		return func(f driveFile) bool { return slices.Contains(f.Parents, fakeDriveUnquote(arg[1])) }
	}},
	{regexp.MustCompile(`^(name|mimeType)\s*(=|!=)\s*` + fakeDriveQuoted), func(arg []string) fakeDriveMatch {
		return func(f driveFile) bool {
			value := f.Name
			if arg[1] == "mimeType" {
				value = f.MimeType
			}
			return (value == fakeDriveUnquote(arg[3])) == (arg[2] == "=")
		}
	}},
	{regexp.MustCompile(`^properties has \{\s*key=` + fakeDriveQuoted + ` and value=` + fakeDriveQuoted + `\s*\}`), func(arg []string) fakeDriveMatch {
		return func(f driveFile) bool {
			value, ok := f.Properties[fakeDriveUnquote(arg[1])]
			return ok && value == fakeDriveUnquote(arg[2])
		}
	}},
}

func fakeDriveUnquote(s string) string {
	return strings.NewReplacer(`\\`, `\`, `\'`, `'`).Replace(s)
}

// parseFakeDriveQuery understands the part of Drive's search language Nex uses: terms, and, or, parentheses.
func parseFakeDriveQuery(query string) (fakeDriveMatch, error) {
	rest := strings.TrimSpace(query)
	if rest == "" {
		return func(driveFile) bool { return true }, nil
	}
	var either func() (fakeDriveMatch, error)
	take := func(word string) bool {
		after, ok := strings.CutPrefix(rest, word)
		if ok {
			rest = strings.TrimSpace(after)
		}
		return ok
	}
	term := func() (fakeDriveMatch, error) {
		if take("(") {
			match, err := either()
			if err == nil && !take(")") {
				err = fmt.Errorf("missing ) at %q", rest)
			}
			return match, err
		}
		for _, known := range fakeDriveTerms {
			if arg := known.pattern.FindStringSubmatch(rest); arg != nil {
				take(arg[0])
				return known.match(arg), nil
			}
		}
		return nil, fmt.Errorf("unknown term at %q", rest)
	}
	both := func() (fakeDriveMatch, error) {
		match, err := term()
		for err == nil && take("and ") {
			left := match
			var right fakeDriveMatch
			right, err = term()
			match = func(f driveFile) bool { return left(f) && right(f) }
		}
		return match, err
	}
	either = func() (fakeDriveMatch, error) {
		match, err := both()
		for err == nil && take("or ") {
			left := match
			var right fakeDriveMatch
			right, err = both()
			match = func(f driveFile) bool { return left(f) || right(f) }
		}
		return match, err
	}
	match, err := either()
	if err == nil && rest != "" {
		err = fmt.Errorf("unexpected text at %q", rest)
	}
	return match, err
}
