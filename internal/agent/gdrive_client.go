// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	driveTokenURL  = "https://oauth2.googleapis.com/token"
	driveAPIURL    = "https://www.googleapis.com/drive/v3"
	driveUploadURL = "https://www.googleapis.com/upload/drive/v3"

	driveFolderType         = "application/vnd.google-apps.folder"
	driveRootProperty       = "nexRoot"    // "1" on the root folder only
	driveRepositoryProperty = "nexRepo"    // the root folder's ID, on everything inside it
	driveStateProperty      = "nexStateID" // on a point folder: the ID its .nex-state file must have

	driveFileFields      = "id,name,mimeType,parents,properties,size,sha256Checksum,createdTime,modifiedTime,ownedByMe,trashed"
	driveUploadChunk     = 32 << 20
	driveDownloads       = 8 // connections for one large file: Google limits the speed of each
	driveReadTimeout     = 2 * time.Minute
	driveRetryLimit      = 10 * time.Minute // of waiting without progress
	driveLimitMemory     = time.Hour
	driveSharedFolderTTL = 5 * time.Minute
	driveIDLife          = 7 * 24 * time.Hour // as long as Google keeps an upload
	driveReplyLimit      = 32 << 20
	driveMaxDepth        = 100 // Google allows no deeper folders
	driveUploadStarts    = 3
)

// New files took up to 6.7 seconds to appear in measured listings.
// Google gives no upper bound, so driveListingDelay allows extra time.
var driveListingDelay = 30 * time.Second

// driveDownloadPart is how much of a large file one request reads. A reader holds driveDownloads of them
// in memory. It is a variable for tests only.
var driveDownloadPart int64 = 16 << 20

// A clock that predates this client is invalid even without a service time check.
var driveClockFloor = time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)

type driveEnvironment struct {
	tokenURL, apiURL, uploadURL string
	tls                         *tls.Config // nil: the host's certificate authorities
	now                         func() time.Time
	sleep                       func(context.Context, time.Duration) error
	refreshLimit                time.Duration // for one token request
}

// driveEnv is a variable for tests only.
var driveEnv = driveEnvironment{tokenURL: driveTokenURL, apiURL: driveAPIURL, uploadURL: driveUploadURL,
	now: time.Now, sleep: driveSleep, refreshLimit: driveReadTimeout}

func driveSleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// No Drive error holds a token, a secret, an address or Google's own text. A missing file is os.ErrNotExist.
var (
	errDriveExists      = errors.New("a Google Drive file with this ID already exists")
	errDriveIDDeleted   = errors.New("the Google Drive file with this ID was deleted")
	errDriveForeign     = errors.New("this file is not in Nex's Google Drive folder")
	errDriveSignIn      = errors.New("Google sign-in has ended. Sign in again.")
	errDriveFolderGone  = errors.New("Nex cannot see its Google Drive folder. Check that it was not deleted or put in the trash.")
	errDriveStorageFull = errors.New("Google Drive is full. Free up space or buy more. Restores still work.")
	errDriveUploadLimit = errors.New("Google's daily upload limit is reached. Backups can run again within 24 hours. Restores still work.")
	errDriveClock       = errors.New("This host's clock is wrong. Correct the time, then test again.")
	errDriveOff         = errors.New("Google Drive is turned off in the Google app. Turn it on, then try again.")
	errDriveUnreachable = errors.New("Google Drive could not be reached")
	errDriveCertificate = errors.New("Google Drive's certificate was not accepted")
	errDriveSessionLost = errors.New("Google Drive lost the upload")
)

// driveFailure is any other answer from Google.
type driveFailure struct {
	status int
	reason string
	upload bool // the answer came from the upload address
}

func (e driveFailure) Error() string {
	if e.reason == "" {
		return fmt.Sprintf("Google Drive answered with HTTP %d", e.status)
	}
	return fmt.Sprintf("Google Drive answered with HTTP %d (%s)", e.status, e.reason)
}

// refused reports a rate limit.
func (e driveFailure) refused() bool {
	return e.status == http.StatusTooManyRequests ||
		e.status == http.StatusForbidden && (e.reason == "rateLimitExceeded" || e.reason == "userRateLimitExceeded")
}

func (e driveFailure) busy() bool {
	return e.refused() || e.status >= 500 || e.status == http.StatusRequestTimeout
}

type driveCredential struct {
	Type         string `json:"type"` // "authorized_user"
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RefreshToken string `json:"refresh_token"`
	FolderID     string `json:"folder_id"` // the folder approved at sign-in
	reference    string // local receipt holding this credential
}

type driveFile struct {
	ID, Name, MimeType, SHA256 string
	Parents                    []string
	Size                       int64
	Created, Modified          time.Time
	Properties                 map[string]string
	OwnedByMe, Trashed         bool
}

type driveFileJSON struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	MimeType   string            `json:"mimeType,omitempty"`
	Parents    []string          `json:"parents,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
	Size       int64             `json:"size,omitempty,string"`
	SHA256     string            `json:"sha256Checksum,omitempty"`
	Created    time.Time         `json:"createdTime,omitzero"`
	Modified   time.Time         `json:"modifiedTime,omitzero"`
	OwnedByMe  bool              `json:"ownedByMe,omitempty"`
	Trashed    bool              `json:"trashed,omitempty"`
}

func (f driveFileJSON) file() driveFile {
	return driveFile{ID: f.ID, Name: f.Name, MimeType: f.MimeType, SHA256: f.SHA256, Parents: f.Parents, Size: f.Size,
		Created: f.Created, Modified: f.Modified, Properties: f.Properties, OwnedByMe: f.OwnedByMe, Trashed: f.Trashed}
}

// creation is what Google needs to make the file; the rest is Google's to report.
func (f driveFile) creation() io.ReaderAt {
	raw, _ := json.Marshal(driveFileJSON{ID: f.ID, Name: f.Name, MimeType: f.MimeType, Parents: f.Parents, Properties: f.Properties})
	return bytes.NewReader(raw)
}

type driveAbout struct {
	AccountID, Email string
	Limit, Usage     int64 // Limit 0: unlimited. Usage can be over the limit
}

// driveClient talks to Google for one account. Everything about files goes through a driveRoot.
type driveClient struct {
	accountID  string
	credential driveCredential
	env        driveEnvironment
	http       *http.Client

	mu         sync.Mutex
	token      string
	expires    time.Time
	refreshing *driveRefresh
	generated  map[string]time.Time // IDs Google reserved for this client and no file has yet, and when
	recent     *driveChanges
}

type driveFolderKey struct {
	root string
	path string
}

type driveFolderLock struct {
	ch   chan struct{}
	refs int
}

type driveSharedFolder struct {
	reference string
	expires   time.Time
}

type driveSharedFlight struct {
	done chan struct{}
	err  error
}

// driveChanges is what this process did in an account that a listing may not show yet.
type driveChanges struct {
	mu        sync.Mutex
	folders   map[driveFolderKey]*driveFolderLock // serialize creation of missing folders per (root, path)
	shared    map[driveFolderKey]driveSharedFolder
	flights   map[driveFolderKey]*driveSharedFlight
	sharedGen uint64
	byFile    map[string]driveChange // by file ID
}

func newDriveChanges() *driveChanges {
	return &driveChanges{
		folders: map[driveFolderKey]*driveFolderLock{},
		shared:  map[driveFolderKey]driveSharedFolder{},
		flights: map[driveFolderKey]*driveSharedFlight{},
		byFile:  map[string]driveChange{},
	}
}

func (c *driveChanges) lockFolder(ctx context.Context, rootID, dir string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := driveFolderKey{root: rootID, path: dir}
	c.mu.Lock()
	if c.folders == nil {
		c.folders = map[driveFolderKey]*driveFolderLock{}
	}
	lock := c.folders[key]
	if lock == nil {
		lock = &driveFolderLock{ch: make(chan struct{}, 1)}
		c.folders[key] = lock
	}
	lock.refs++
	c.mu.Unlock()

	dropRef := func() {
		c.mu.Lock()
		lock.refs--
		if lock.refs == 0 && c.folders[key] == lock {
			delete(c.folders, key)
		}
		c.mu.Unlock()
	}

	select {
	case lock.ch <- struct{}{}:
		return func() {
			<-lock.ch
			dropRef()
		}, nil
	case <-ctx.Done():
		dropRef()
		return nil, ctx.Err()
	}
}

func (c *driveChanges) ensureShared(ctx context.Context, rootID, dir, reference string, now func() time.Time, verify func(context.Context) error) error {
	key := driveFolderKey{root: rootID, path: dir}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		c.mu.Lock()
		ts := now()
		maps.DeleteFunc(c.shared, func(_ driveFolderKey, entry driveSharedFolder) bool {
			return !ts.Before(entry.expires)
		})
		if entry, ok := c.shared[key]; ok && entry.reference == reference && ts.Before(entry.expires) {
			c.mu.Unlock()
			return nil
		}
		if flight := c.flights[key]; flight != nil {
			c.mu.Unlock()
			select {
			case <-flight.done:
				if flight.err == nil {
					continue
				}
				if (errors.Is(flight.err, context.Canceled) || errors.Is(flight.err, context.DeadlineExceeded)) && ctx.Err() == nil {
					continue
				}
				return flight.err
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if c.flights == nil {
			c.flights = map[driveFolderKey]*driveSharedFlight{}
		}
		gen := c.sharedGen
		flight := &driveSharedFlight{done: make(chan struct{})}
		c.flights[key] = flight
		c.mu.Unlock()

		return c.runSharedFlight(ctx, key, reference, gen, flight, now, verify)
	}
}

func (c *driveChanges) runSharedFlight(ctx context.Context, key driveFolderKey, reference string, gen uint64, flight *driveSharedFlight, now func() time.Time, verify func(context.Context) error) (err error) {
	completed := false
	defer func() {
		c.mu.Lock()
		if !completed {
			flight.err = errors.New("shared folder verification interrupted")
		} else {
			if err == nil && c.sharedGen == gen {
				if c.shared == nil {
					c.shared = map[driveFolderKey]driveSharedFolder{}
				}
				c.shared[key] = driveSharedFolder{reference: reference, expires: now().Add(driveSharedFolderTTL)}
			}
			flight.err = err
		}
		delete(c.flights, key)
		close(flight.done)
		c.mu.Unlock()
	}()
	err = verify(ctx)
	completed = true
	return err
}

func (c *driveChanges) forgetSharedRoot(rootID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sharedGen++
	maps.DeleteFunc(c.shared, func(key driveFolderKey, _ driveSharedFolder) bool { return key.root == rootID })
}

func (c *driveChanges) forgetSharedReference(reference string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sharedGen++
	maps.DeleteFunc(c.shared, func(_ driveFolderKey, entry driveSharedFolder) bool { return entry.reference == reference })
}

type driveChange struct {
	file    driveFile
	deleted bool
	at      time.Time
}

type driveRefresh struct {
	done  chan struct{}
	token string
	err   error
}

var (
	driveClientsMu    sync.Mutex
	driveClients      = map[string]*driveClient{} // by account
	driveRecent       sync.Map                    // account to its *driveChanges, which outlives a client
	driveUploadLimits sync.Map                    // account to the time.Time uploads may be tried again
)

// Retiring a receipt must release its tokens without evicting a replacement on the same account.
func forgetDriveClient(reference string) {
	driveContents.forget(reference)
	driveRecent.Range(func(_, value any) bool {
		value.(*driveChanges).forgetSharedReference(reference)
		return true
	})
	driveClientsMu.Lock()
	defer driveClientsMu.Unlock()
	maps.DeleteFunc(driveClients, func(_ string, c *driveClient) bool { return c.credential.reference == reference })
}

// driveClientFor returns this process's client for an account, so its users share a token. A new credential
// replaces the client, and the old refresh token leaves memory when its last user is done. Without an
// account, as during a sign-in, the client is the caller's alone.
func driveClientFor(accountID string, credential driveCredential) *driveClient {
	return getDriveClient(accountID, credential, true)
}

// A receipt can be retired between resolution and opening the repository. Only
// resolution under clusterSecretMu may put that credential in the cache.
func resolvedDriveClient(accountID string, credential driveCredential) *driveClient {
	return getDriveClient(accountID, credential, false)
}

func getDriveClient(accountID string, credential driveCredential, remember bool) *driveClient {
	driveClientsMu.Lock()
	defer driveClientsMu.Unlock()
	if c := driveClients[accountID]; c != nil && c.credential == credential {
		return c
	}
	c := &driveClient{accountID: accountID, credential: credential, env: driveEnv,
		generated: map[string]time.Time{}, recent: newDriveChanges()}
	c.http = c.newHTTPClient(false)
	if accountID != "" {
		recent, _ := driveRecent.LoadOrStore(accountID, c.recent)
		c.recent = recent.(*driveChanges)
		if remember {
			driveClients[accountID] = c
		}
	}
	return c
}

func (c *driveClient) newHTTPClient(anyCertificate bool) *http.Client {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.env.tls != nil {
		config = c.env.tls.Clone()
	}
	config.Time = c.env.now
	config.InsecureSkipVerify = anyCertificate
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	return &http.Client{
		// Without HTTP/2, each transfer has its own connection to watch for progress.
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment, TLSClientConfig: config,
			TLSHandshakeTimeout: 30 * time.Second, IdleConnTimeout: 90 * time.Second, MaxIdleConnsPerHost: driveDownloads,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := dialer.DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return progressConn{conn, driveReadTimeout}, nil
			},
		},
		// A redirect would take the token somewhere else. 308 is also how an upload says "go on".
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// uploadLimit is errDriveUploadLimit while Google's refusal is remembered.
func (c *driveClient) uploadLimit() error {
	if until, ok := driveUploadLimits.Load(c.accountID); ok && c.env.now().Before(until.(time.Time)) {
		return errDriveUploadLimit
	}
	return nil
}

// accessToken returns a token other than rejected. Callers that need a new one share one request,
// which goes on when the caller that started it gives up.
func (c *driveClient) accessToken(ctx context.Context, rejected string) (string, error) {
	c.mu.Lock()
	if c.token != "" && c.token != rejected && c.env.now().Before(c.expires) {
		defer c.mu.Unlock()
		return c.token, nil
	}
	call := c.refreshing
	if call == nil {
		call = &driveRefresh{done: make(chan struct{})}
		c.refreshing = call
		go c.refresh(call)
	}
	c.mu.Unlock()
	select {
	case <-call.done:
		return call.token, call.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (c *driveClient) refresh(call *driveRefresh) {
	ctx, cancel := context.WithTimeout(context.Background(), c.env.refreshLimit)
	defer cancel()
	token, lifetime, err := c.requestToken(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		err = errDriveUnreachable
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil {
		// Renewed a minute early, so a token does not end on its way to Google.
		c.token, c.expires = token, c.env.now().Add(lifetime-time.Minute)
	}
	call.token, call.err = token, err
	c.refreshing = nil
	close(call.done)
}

func (c *driveClient) requestToken(ctx context.Context) (string, time.Duration, error) {
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {c.credential.ClientID},
		"client_secret": {c.credential.ClientSecret}, "refresh_token": {c.credential.RefreshToken}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.env.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, errDriveUnreachable
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := c.http.Do(request)
	if err != nil {
		return "", 0, c.connectionError(ctx, request.URL, err)
	}
	raw, err := readDriveReply(ctx, response)
	if err != nil {
		return "", 0, err
	}
	var reply struct {
		Token   string `json:"access_token"`
		Expires int64  `json:"expires_in"`
		Error   string `json:"error"`
	}
	readable := json.Unmarshal(raw, &reply) == nil
	if response.StatusCode == http.StatusOK && readable && reply.Token != "" {
		return reply.Token, time.Duration(reply.Expires) * time.Second, nil
	}
	switch reply.Error {
	case "invalid_grant", "invalid_client", "deleted_client", "unauthorized_client":
		return "", 0, errDriveSignIn
	}
	return "", 0, newDriveFailure(response.StatusCode, reply.Error)
}

var driveReason = regexp.MustCompile(`^[A-Za-z_]{1,64}$`)

func newDriveFailure(status int, reason string) driveFailure {
	if !driveReason.MatchString(reason) {
		reason = ""
	}
	return driveFailure{status: status, reason: reason}
}

func readDriveReply(ctx context.Context, response *http.Response) ([]byte, error) {
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, driveReplyLimit+1))
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, errDriveUnreachable
	}
	if len(raw) > driveReplyLimit {
		return nil, newDriveFailure(response.StatusCode, "tooLarge")
	}
	return raw, nil
}

// connectionError replaces an error that can hold an address with one of Nex's own.
func (c *driveClient) connectionError(ctx context.Context, address *url.URL, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired && c.clockWrong(ctx, address) {
		return errDriveClock
	}
	var refused *tls.CertificateVerificationError
	if errors.As(err, &refused) {
		return errDriveCertificate
	}
	return errDriveUnreachable
}

// clockWrong compares this host's clock with the service's. The certificate cannot be checked with a
// wrong clock, so the request carries nothing and its answer only chooses which error to show.
func (c *driveClient) clockWrong(ctx context.Context, address *url.URL) bool {
	if c.env.now().Before(driveClockFloor) {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, address.Scheme+"://"+address.Host+"/", nil)
	if err != nil {
		return false
	}
	client := c.newHTTPClient(true)
	defer client.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	_ = response.Body.Close()
	date, err := http.ParseTime(response.Header.Get("Date"))
	return err == nil && c.env.now().Sub(date).Abs() > 5*time.Minute
}

type driveRequest struct {
	method, url string
	query       url.Values
	header      map[string]string
	content     io.ReaderAt // length bytes from offset are sent
	offset      int64
	length      int64
	upload      bool         // it sends file content, so the daily limit can refuse it
	stream      bool         // leave the reply's body to the caller
	recheck     func() error // before each destructive attempt, including retries
}

func driveJSONRequest(method, address string, body io.ReaderAt) driveRequest {
	return driveRequest{method: method, url: address, query: url.Values{"fields": {driveFileFields}}, content: body,
		length: body.(*bytes.Reader).Size(), header: map[string]string{"Content-Type": "application/json; charset=UTF-8"}}
}

// driveContent remembers a local read error, which the HTTP client would report as a broken connection.
type driveContent struct {
	section *io.SectionReader
	left    int64
	failed  atomic.Pointer[error]
}

func (d *driveContent) Read(p []byte) (int, error) {
	n, err := d.section.Read(p)
	d.left -= int64(n)
	if err == io.EOF && d.left > 0 {
		err = io.ErrUnexpectedEOF
	}
	if err != nil && err != io.EOF {
		d.failed.Store(&err)
	}
	return n, err
}

// exchange sends a request once, and once more with a new token when Google refuses the token.
func (c *driveClient) exchange(ctx context.Context, q driveRequest) (*http.Response, []byte, error) {
	token := ""
	for {
		renewed := token != ""
		var err error
		if token, err = c.accessToken(ctx, token); err != nil {
			return nil, nil, err
		}
		if q.recheck != nil {
			if err := q.recheck(); err != nil {
				return nil, nil, err
			}
		}
		response, raw, err := c.send(ctx, q, token)
		var failure driveFailure
		if errors.As(err, &failure) && failure.status == http.StatusUnauthorized && !renewed {
			continue
		}
		return response, raw, err
	}
}

func (c *driveClient) send(ctx context.Context, q driveRequest, token string) (*http.Response, []byte, error) {
	content := &driveContent{left: q.length}
	var body io.Reader = http.NoBody
	if q.length > 0 {
		content.section = io.NewSectionReader(q.content, q.offset, q.length)
		body = content
	}
	address := q.url
	if q.query != nil {
		address += "?" + q.query.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, q.method, address, body)
	if err != nil {
		return nil, nil, errDriveUnreachable
	}
	request.ContentLength = q.length
	request.Header.Set("Authorization", "Bearer "+token)
	for name, value := range q.header {
		request.Header.Set(name, value)
	}
	response, err := c.http.Do(request)
	if err != nil {
		if local := content.failed.Load(); local != nil {
			return nil, nil, *local
		}
		return nil, nil, c.connectionError(ctx, request.URL, err)
	}
	success := response.StatusCode/100 == 2 || q.upload && response.StatusCode == http.StatusPermanentRedirect
	if success && q.stream {
		return response, nil, nil
	}
	raw, err := readDriveReply(ctx, response)
	if err != nil {
		return nil, nil, err
	}
	if !success {
		return nil, nil, driveReplyError(response.StatusCode, raw, q.upload)
	}
	return response, raw, nil
}

func driveReplyError(status int, raw []byte, upload bool) error {
	var reply struct {
		Error struct {
			Errors []struct {
				Reason   string `json:"reason"`
				Message  string `json:"message"`
				Location string `json:"location"`
			} `json:"errors"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &reply) != nil || len(reply.Error.Errors) == 0 {
		return driveFailure{status: status, upload: upload}
	}
	detail := reply.Error.Errors[0]
	switch {
	case status == http.StatusConflict && detail.Reason == "fileIdInUse":
		return errDriveExists
	case status == http.StatusBadRequest && detail.Reason == "invalid" && detail.Location == "fileId":
		return errDriveIDDeleted
	case status == http.StatusNotFound && detail.Reason == "notFound":
		return os.ErrNotExist
	case status == http.StatusForbidden && detail.Reason == "storageQuotaExceeded":
		return errDriveStorageFull
	case status == http.StatusForbidden && detail.Reason == "accessNotConfigured":
		return errDriveOff
	}
	failure := newDriveFailure(status, detail.Reason)
	failure.upload = upload
	// The daily limit has the same reason as an ordinary rate limit. Other Drive programs tell it by this
	// exact message; drivePatience catches it when the message differs.
	if upload && failure.refused() && detail.Message == "User rate limit exceeded." {
		return errDriveUploadLimit
	}
	return failure
}

// drivePatience spaces out retries and gives up after waiting driveRetryLimit without progress. Only the
// waits count: on a slow line sending one chunk can take longer than the limit.
type drivePatience struct {
	env         driveEnvironment
	waited      time.Duration // since the last progress
	delay       time.Duration
	onlyRefused bool  // every failure since the last progress was a rate limit on an upload
	answer      error // Google's last error since the last progress
}

// driveLateAnswer is a timeout, and reads as one, that knows which error Google gave until then.
type driveLateAnswer struct{ answer error }

func (driveLateAnswer) Error() string { return context.DeadlineExceeded.Error() }
func (driveLateAnswer) Unwrap() error { return context.DeadlineExceeded }

// ended is why the caller's context ended the tries.
func (p *drivePatience) ended(err error) error {
	if p.answer != nil && errors.Is(err, context.DeadlineExceeded) {
		return driveLateAnswer{p.answer}
	}
	return err
}

func (c *driveClient) patience() *drivePatience {
	p := &drivePatience{env: c.env}
	p.progress()
	return p
}

func (p *drivePatience) progress() {
	p.waited, p.delay, p.onlyRefused, p.answer = 0, time.Second, true, nil
}

// next waits before another try, or returns the error to give up with.
func (p *drivePatience) next(ctx context.Context, err error) error {
	var failure driveFailure
	isFailure := errors.As(err, &failure)
	if !errors.Is(err, errDriveUnreachable) && !(isFailure && failure.busy()) {
		return p.ended(err)
	}
	if isFailure {
		p.answer = failure
	}
	p.onlyRefused = p.onlyRefused && isFailure && failure.upload && failure.refused()
	if p.waited+p.delay > driveRetryLimit {
		if p.onlyRefused {
			return errDriveUploadLimit
		}
		return err
	}
	wait := p.delay/2 + rand.N(p.delay/2)
	p.waited += wait
	p.delay = min(p.delay*2, 64*time.Second)
	return p.ended(p.env.sleep(ctx, wait))
}

// try sends a request until it is answered or patience ends.
func (c *driveClient) try(ctx context.Context, p *drivePatience, q driveRequest) (*http.Response, []byte, error) {
	for {
		response, raw, err := c.exchange(ctx, q)
		if err == nil {
			p.answer = nil
			return response, raw, nil
		}
		if err = p.next(ctx, err); err != nil {
			return nil, nil, err
		}
	}
}

// call sends a request and decodes its answer into reply.
func (c *driveClient) call(ctx context.Context, q driveRequest, reply any) error {
	response, raw, err := c.try(ctx, c.patience(), q)
	if err == nil && json.Unmarshal(raw, reply) != nil {
		err = driveFailure{status: response.StatusCode, reason: "unreadable"}
	}
	return err
}

func (c *driveClient) fileURL(id string) string { return c.env.apiURL + "/files/" + url.PathEscape(id) }

// get reads any file by ID. Only Root and driveRoot's checked calls may use it.
func (c *driveClient) get(ctx context.Context, id string) (driveFile, error) {
	var reply driveFileJSON
	err := c.call(ctx, driveRequest{method: http.MethodGet, url: c.fileURL(id), query: url.Values{"fields": {driveFileFields}}}, &reply)
	if err == nil && reply.ID != id {
		err = driveFailure{status: http.StatusOK, reason: "unreadable"}
	}
	return reply.file(), err
}

func (c *driveClient) list(ctx context.Context, q string) ([]driveFile, error) {
	query := url.Values{"q": {q}, "spaces": {"drive"}, "pageSize": {"1000"},
		"fields": {"nextPageToken,incompleteSearch,files(" + driveFileFields + ")"}}
	var files []driveFile
	for {
		var page struct {
			Next       string          `json:"nextPageToken"`
			Incomplete bool            `json:"incompleteSearch"`
			Files      []driveFileJSON `json:"files"`
		}
		if err := c.call(ctx, driveRequest{method: http.MethodGet, url: c.env.apiURL + "/files", query: query}, &page); err != nil {
			return nil, err
		}
		if page.Incomplete {
			return nil, driveFailure{status: http.StatusOK, reason: "incompleteSearch"}
		}
		for _, f := range page.Files {
			files = append(files, f.file())
		}
		if page.Next == "" {
			return files, nil
		}
		query.Set("pageToken", page.Next)
	}
}

func (c *driveClient) About(ctx context.Context) (driveAbout, error) {
	var reply struct {
		User struct {
			ID    string `json:"permissionId"`
			Email string `json:"emailAddress"`
		} `json:"user"`
		Quota struct {
			Limit int64 `json:"limit,string"`
			Usage int64 `json:"usage,string"`
		} `json:"storageQuota"`
	}
	err := c.call(ctx, driveRequest{method: http.MethodGet, url: c.env.apiURL + "/about",
		query: url.Values{"fields": {"user(permissionId,emailAddress),storageQuota(limit,usage)"}}}, &reply)
	return driveAbout{AccountID: reply.User.ID, Email: reply.User.Email, Limit: reply.Quota.Limit, Usage: reply.Quota.Usage}, err
}

// GenerateIDs reserves up to 1,000 IDs. Only these, and a state file's ID, can name a new file.
func (c *driveClient) GenerateIDs(ctx context.Context, n int) ([]string, error) {
	var reply struct {
		IDs []string `json:"ids"`
	}
	err := c.call(ctx, driveRequest{method: http.MethodGet, url: c.env.apiURL + "/files/generateIds",
		query: url.Values{"count": {strconv.Itoa(n)}, "space": {"drive"}, "type": {"files"}}}, &reply)
	if err != nil {
		return nil, err
	}
	if len(reply.IDs) != n || slices.Contains(reply.IDs, "") {
		return nil, driveFailure{status: http.StatusOK, reason: "unreadable"}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.env.now()
	maps.DeleteFunc(c.generated, func(_ string, at time.Time) bool { return now.Sub(at) > driveIDLife })
	for _, id := range reply.IDs {
		c.generated[id] = now
	}
	return reply.IDs, nil
}

// usedID forgets an ID that a file has now.
func (c *driveClient) usedID(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.generated, id)
}

// changed keeps a change for List. An hour is longer than any listing takes.
func (c *driveClient) changed(f driveFile, deleted bool) {
	c.recent.mu.Lock()
	defer c.recent.mu.Unlock()
	now := c.env.now()
	maps.DeleteFunc(c.recent.byFile, func(_ string, change driveChange) bool { return now.Sub(change.at) > time.Hour })
	c.recent.byFile[f.ID] = driveChange{file: f, deleted: deleted, at: now}
}

func driveQuote(value string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(value) + "'"
}

func driveOwnQuery(property, value string) string {
	return "properties has { key=" + driveQuote(property) + " and value=" + driveQuote(value) + " } and trashed=false and 'me' in owners"
}

// Roots lists the root folders this account owns, oldest first. A folder someone shared is never one.
func (c *driveClient) Roots(ctx context.Context) ([]driveFile, error) {
	files, err := c.list(ctx, driveOwnQuery(driveRootProperty, "1"))
	files = slices.DeleteFunc(files, func(f driveFile) bool {
		return !f.OwnedByMe || f.Trashed || f.MimeType != driveFolderType || f.Properties[driveRootProperty] != "1"
	})
	slices.SortFunc(files, func(a, b driveFile) int { return cmp.Or(a.Created.Compare(b.Created), cmp.Compare(a.ID, b.ID)) })
	return files, err
}

// CreateRoot makes a root folder with an ID from GenerateIDs, at the top of the account's Drive.
func (c *driveClient) CreateRoot(ctx context.Context, id, name string) (driveFile, error) {
	var reply driveFileJSON
	f := driveFile{ID: id, Name: name, MimeType: driveFolderType, Properties: map[string]string{driveRootProperty: "1"}}
	err := c.call(ctx, driveJSONRequest(http.MethodPost, c.env.apiURL+"/files", f.creation()), &reply)
	if err == nil {
		c.usedID(id)
	}
	return reply.file(), err
}

// driveRoot is the only way to a file: it reaches what is in one root folder and nothing else.
// It accepts a file it has listed or made itself, by ID; what the caller says about the file proves nothing.
type driveRoot struct {
	c  *driveClient
	id string

	mu     sync.Mutex
	opened bool
	known  map[string]driveFile // own files with this repository's mark
}

func (c *driveClient) root(folderID string) *driveRoot {
	return &driveRoot{c: c, id: folderID, known: map[string]driveFile{}}
}

// Root reads the root folder by its registered ID. Every other call does this once first: listing a
// folder that is in the trash would otherwise look like an empty repository.
func (r *driveRoot) Root(ctx context.Context) (driveFile, error) {
	f, err := r.c.get(ctx, r.id)
	if errors.Is(err, os.ErrNotExist) || err == nil && (!f.OwnedByMe || f.Trashed || f.MimeType != driveFolderType) {
		err = errDriveFolderGone
	}
	if err != nil {
		if errors.Is(err, errDriveFolderGone) {
			r.c.recent.forgetSharedRoot(r.id)
		}
		return driveFile{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.opened = true
	return f, nil
}

func (r *driveRoot) open(ctx context.Context) error {
	r.mu.Lock()
	opened := r.opened
	r.mu.Unlock()
	if opened {
		return nil
	}
	_, err := r.Root(ctx)
	return err
}

func (r *driveRoot) marked(f driveFile) bool {
	return f.OwnedByMe && f.ID != r.id && f.Properties[driveRepositoryProperty] == r.id
}

func (r *driveRoot) remember(files ...driveFile) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range files {
		r.known[f.ID] = f
	}
}

func (r *driveRoot) lookup(id string) (driveFile, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.known[id]
	return f, ok
}

// leadsHere follows parents up to the root folder.
func (r *driveRoot) leadsHere(parents []string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for range driveMaxDepth {
		if len(parents) != 1 {
			return false
		}
		if parents[0] == r.id {
			return true
		}
		parents = r.known[parents[0]].Parents
	}
	return false
}

// inside is leadsHere, after listing Nex's folders once when a parent has not been seen yet.
func (r *driveRoot) inside(ctx context.Context, parents []string) error {
	if r.leadsHere(parents) {
		return nil
	}
	if _, err := r.List(ctx, "mimeType = "+driveQuote(driveFolderType)); err != nil {
		return err
	}
	if !r.leadsHere(parents) {
		return errDriveForeign
	}
	return nil
}

// check returns what this handle knows about a file, or errDriveForeign before any request names it.
func (r *driveRoot) check(ctx context.Context, id string) (driveFile, error) {
	if err := r.open(ctx); err != nil {
		return driveFile{}, err
	}
	f, ok := r.lookup(id)
	if !ok {
		return driveFile{}, errDriveForeign
	}
	return f, r.inside(ctx, f.Parents)
}

// checkNew allows an ID Google generated for this client, or the state file ID named by its parent folder,
// in a folder of this repository.
func (r *driveRoot) checkNew(ctx context.Context, f driveFile) error {
	if err := r.open(ctx); err != nil {
		return err
	}
	if len(f.Parents) != 1 || f.ID == "" || f.ID == r.id {
		return errDriveForeign
	}
	var parent driveFile
	if f.Parents[0] != r.id {
		var err error
		if parent, err = r.check(ctx, f.Parents[0]); err != nil {
			return err
		}
	}
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	if _, ok := r.c.generated[f.ID]; !ok && parent.Properties[driveStateProperty] != f.ID {
		return errDriveForeign
	}
	return nil
}

// accept trusts Google's answer about a new file only if it is this repository's and where it should be.
func (r *driveRoot) accept(got, want driveFile) (driveFile, error) {
	if got.ID != want.ID || !r.marked(got) || !slices.Equal(got.Parents, want.Parents) {
		return driveFile{}, errDriveForeign
	}
	r.remember(got)
	r.c.usedID(got.ID)
	if !got.Trashed {
		r.c.changed(got, false)
	}
	return got, nil
}

// Get reads a file again. It also reads an ID that Create or Upload was given, with the same parent,
// to learn who made it. A file in the trash is missing, as it is in a listing.
func (r *driveRoot) Get(ctx context.Context, f driveFile) (driveFile, error) {
	if _, ok := r.lookup(f.ID); !ok {
		if err := r.checkNew(ctx, f); err != nil {
			return driveFile{}, err
		}
		got, err := r.c.get(ctx, f.ID)
		if err != nil {
			return driveFile{}, err
		}
		if got, err = r.accept(got, f); err == nil && got.Trashed {
			return driveFile{}, os.ErrNotExist
		}
		return got, err
	}
	if _, err := r.check(ctx, f.ID); err != nil {
		return driveFile{}, err
	}
	got, err := r.c.get(ctx, f.ID)
	if err != nil {
		return driveFile{}, err
	}
	if !r.marked(got) {
		return driveFile{}, errDriveForeign
	}
	if err := r.inside(ctx, got.Parents); err != nil {
		return driveFile{}, err
	}
	r.remember(got)
	if got.Trashed {
		return driveFile{}, os.ErrNotExist
	}
	return got, nil
}

// List returns this repository's files that also match q, a Drive search term, or all of them. A file can
// be listed before the folder it is in. What this process changed less than driveListingDelay ago is right
// even when Google's listing is not; a new file is added only to a listing of all files.
func (r *driveRoot) List(ctx context.Context, q string) ([]driveFile, error) {
	return r.list(ctx, q, func(driveFile) bool { return q == "" })
}

// Folders lists the folders of these names, wherever they are, with this process's new ones.
func (r *driveRoot) Folders(ctx context.Context, names []string) ([]driveFile, error) {
	terms := make([]string, len(names))
	for i, name := range names {
		terms[i] = "name = " + driveQuote(name)
	}
	return r.list(ctx, "mimeType = "+driveQuote(driveFolderType)+" and ("+strings.Join(terms, " or ")+")", func(f driveFile) bool {
		return f.MimeType == driveFolderType && slices.Contains(names, f.Name)
	})
}

// Within lists what is directly in these folders, with this process's new files.
func (r *driveRoot) Within(ctx context.Context, folders []driveFile) ([]driveFile, error) {
	terms := make([]string, len(folders))
	for i, folder := range folders {
		terms[i] = driveQuote(folder.ID) + " in parents"
	}
	return r.list(ctx, strings.Join(terms, " or "), func(f driveFile) bool {
		return slices.ContainsFunc(folders, func(folder driveFile) bool { return slices.Contains(f.Parents, folder.ID) })
	})
}

// list adds the new files that match to what Google lists for q.
func (r *driveRoot) list(ctx context.Context, q string, match func(driveFile) bool) ([]driveFile, error) {
	if err := r.open(ctx); err != nil {
		return nil, err
	}
	query := driveOwnQuery(driveRepositoryProperty, r.id)
	if q != "" {
		query += " and (" + q + ")"
	}
	began := r.c.env.now()
	files, err := r.c.list(ctx, query)
	if err != nil {
		return nil, err
	}
	files = slices.DeleteFunc(files, func(f driveFile) bool { return f.Trashed || !r.marked(f) })
	made, gone := r.recentChanges(began)
	for i, f := range files {
		if own, ok := made[f.ID]; ok && !f.Modified.After(own.Modified) {
			files[i] = own
		}
		delete(made, f.ID)
	}
	r.remember(files...)
	for _, f := range made {
		r.remember(f)
		if match(f) {
			files = append(files, f)
		}
	}
	// Google lists what was in a deleted folder for some seconds more.
	for removed := true; removed; {
		removed = false
		files = slices.DeleteFunc(files, func(f driveFile) bool {
			if !gone[f.ID] && !slices.ContainsFunc(f.Parents, func(parent string) bool { return gone[parent] }) {
				return false
			}
			gone[f.ID], removed = true, true
			return true
		})
	}
	return files, nil
}

// recentChanges returns the files this process made or renamed too shortly before began for a listing to be
// sure to show it, and those it deleted.
func (r *driveRoot) recentChanges(began time.Time) (made map[string]driveFile, gone map[string]bool) {
	made, gone = map[string]driveFile{}, map[string]bool{}
	r.c.recent.mu.Lock()
	defer r.c.recent.mu.Unlock()
	for id, change := range r.c.recent.byFile {
		switch {
		case !r.marked(change.file):
		case change.deleted:
			gone[id] = true // for good, so however long ago
		case began.Sub(change.at) < driveListingDelay:
			made[id] = change.file
		}
	}
	return made, gone
}

// prepare checks a new file and marks it as this repository's.
func (r *driveRoot) prepare(ctx context.Context, f driveFile) (driveFile, error) {
	if err := r.checkNew(ctx, f); err != nil {
		return driveFile{}, err
	}
	f.Properties = maps.Clone(f.Properties)
	if f.Properties == nil {
		f.Properties = map[string]string{}
	}
	f.Properties[driveRepositoryProperty] = r.id
	return f, nil
}

func (r *driveRoot) createError(f driveFile, err error) error {
	if errors.Is(err, os.ErrNotExist) && f.Parents[0] == r.id {
		r.c.recent.forgetSharedRoot(r.id)
		return errDriveFolderGone
	}
	return err
}

// Create makes a folder or a file without content. After errDriveExists, which a lost reply also
// gives, Get tells who made it.
func (r *driveRoot) Create(ctx context.Context, f driveFile) (driveFile, error) {
	f, err := r.prepare(ctx, f)
	if err != nil {
		return driveFile{}, err
	}
	var reply driveFileJSON
	if err := r.c.call(ctx, driveJSONRequest(http.MethodPost, r.c.env.apiURL+"/files", f.creation()), &reply); err != nil {
		return driveFile{}, r.createError(f, err)
	}
	return r.accept(reply.file(), f)
}

// Upload stores f.Size bytes of body as a new file. acked gets each number of bytes when Google first
// confirms them. A used ID is refused only after all bytes are sent.
func (r *driveRoot) Upload(ctx context.Context, f driveFile, body io.ReaderAt, acked func(int64)) (driveFile, error) {
	if err := r.c.uploadLimit(); err != nil {
		return driveFile{}, err
	}
	f, err := r.prepare(ctx, f)
	if err != nil {
		return driveFile{}, err
	}
	if acked == nil {
		acked = func(int64) {}
	}
	u := &driveUpload{r: r, file: f, body: body, acked: acked, patience: r.c.patience()}
	stored, err := u.run(ctx)
	if errors.Is(err, errDriveUploadLimit) {
		driveUploadLimits.Store(r.c.accountID, r.c.env.now().Add(driveLimitMemory))
	}
	return stored, r.createError(f, err)
}

type driveUpload struct {
	r        *driveRoot
	file     driveFile
	body     io.ReaderAt
	acked    func(int64)
	reported int64
	patience *drivePatience
}

func (u *driveUpload) run(ctx context.Context) (driveFile, error) {
	for range driveUploadStarts {
		session, err := u.start(ctx)
		if err != nil {
			return driveFile{}, err
		}
		stored, err := u.send(ctx, session)
		if !errors.Is(err, errDriveSessionLost) {
			return stored, err
		}
		// Google may have finished the file and lost only the answer.
		stored, err = u.r.Get(ctx, u.file)
		if err == nil {
			if stored.Size != u.file.Size {
				return driveFile{}, errDriveExists
			}
			u.report(stored.Size)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return stored, err
		}
	}
	return driveFile{}, errDriveSessionLost
}

// start returns the upload's address, which is a secret.
func (u *driveUpload) start(ctx context.Context) (string, error) {
	c := u.r.c
	q := driveJSONRequest(http.MethodPost, c.env.uploadURL+"/files", u.file.creation())
	q.upload = true
	q.query.Set("uploadType", "resumable")
	q.header["X-Upload-Content-Type"] = "application/octet-stream"
	q.header["X-Upload-Content-Length"] = strconv.FormatInt(u.file.Size, 10)
	response, _, err := c.try(ctx, u.patience, q)
	if err != nil {
		return "", err
	}
	session := response.Header.Get("Location")
	if !strings.HasPrefix(session, c.env.uploadURL+"/") {
		return "", driveFailure{status: response.StatusCode, reason: "noUploadAddress"}
	}
	return session, nil
}

// Aim for a confirmation every four seconds. Drive requires aligned non-final
// chunks. Limit how much a lost connection can make us send again.
func nextDriveUploadChunk(sent int64, elapsed time.Duration) int64 {
	const unit = 256 << 10
	const limit = 256 << 20
	n := sent * int64(4*time.Second) / max(1, int64(elapsed))
	return min(limit, max(unit, n/unit*unit))
}

func (u *driveUpload) send(ctx context.Context, session string) (driveFile, error) {
	// highest is per session, because a new one starts from nothing; driveUploadStarts bounds those.
	size, offset, highest, ask := u.file.Size, int64(0), int64(0), false
	chunk := int64(driveUploadChunk)
	for {
		q := driveRequest{method: http.MethodPut, url: session, upload: true, header: map[string]string{}}
		if ask || size > 0 && offset == size {
			q.header["Content-Range"] = fmt.Sprintf("bytes */%d", size)
		} else if size > 0 {
			q.content, q.offset, q.length = u.body, offset, min(chunk, size-offset)
			q.header["Content-Range"] = fmt.Sprintf("bytes %d-%d/%d", offset, offset+q.length-1, size)
		}
		start := u.r.c.env.now()
		response, raw, err := u.r.c.exchange(ctx, q)
		var failure driveFailure
		switch {
		case err == nil && response.StatusCode != http.StatusPermanentRedirect:
			return u.finish(ctx, raw)
		case err == nil:
			kept, ok := driveKept(response.Header.Get("Range"))
			if !ok || kept > size {
				return driveFile{}, driveFailure{status: response.StatusCode, reason: "badRange"}
			}
			offset = kept
			if kept > highest {
				// A status probe or a partial reply cannot measure a full chunk.
				if q.length > 0 && kept == q.offset+q.length {
					chunk = nextDriveUploadChunk(q.length, u.r.c.env.now().Sub(start))
				} else {
					chunk = min(chunk, driveUploadChunk)
				}
				highest = kept
				u.report(kept)
				u.patience.progress()
			} else if !ask {
				// Google kept nothing new of what was sent.
				err = errDriveUnreachable
				break
			}
			ask = false
			continue
		case errors.Is(err, os.ErrNotExist),
			errors.As(err, &failure) && failure.upload && (failure.status == http.StatusNotFound || failure.status == http.StatusGone):
			return driveFile{}, errDriveSessionLost
		}
		if err := u.patience.next(ctx, err); err != nil {
			return driveFile{}, err
		}
		chunk = min(chunk, driveUploadChunk)
		ask = true
	}
}

func (u *driveUpload) report(kept int64) {
	if kept > u.reported {
		u.acked(kept - u.reported)
		u.reported = kept
	}
}

func (u *driveUpload) finish(ctx context.Context, raw []byte) (driveFile, error) {
	var reply driveFileJSON
	stored, err := driveFile{}, error(nil)
	if json.Unmarshal(raw, &reply) == nil && reply.ID != "" {
		stored, err = u.r.accept(reply.file(), u.file)
	} else if stored, err = u.r.Get(ctx, u.file); errors.Is(err, os.ErrNotExist) {
		err = driveFailure{status: http.StatusOK, reason: "unreadable"}
	}
	if err == nil {
		u.report(u.file.Size)
	}
	return stored, err
}

// driveKept reads how many bytes Google has from "bytes=0-N". Without the header it has none.
func driveKept(header string) (int64, bool) {
	if header == "" {
		return 0, true
	}
	last, ok := strings.CutPrefix(header, "bytes=0-")
	n, err := strconv.ParseInt(last, 10, 64)
	return n + 1, ok && err == nil && n >= 0
}

// Download reads a file's content from offset up to end. A broken read gives errDriveUnreachable; the
// caller goes on from where it stopped.
func (r *driveRoot) Download(ctx context.Context, f driveFile, offset, end int64) (io.ReadCloser, error) {
	known, err := r.check(ctx, f.ID)
	if err != nil {
		return nil, err
	}
	if offset < 0 || offset > end || end > known.Size {
		return nil, fmt.Errorf("download bytes %d to %d of %d", offset, end, known.Size)
	}
	if offset == end {
		return http.NoBody, nil
	}
	q := driveRequest{method: http.MethodGet, url: r.c.fileURL(f.ID), stream: true,
		// Google may take a disk image for malware, and then gives it only to an owner who says so.
		query:  url.Values{"alt": {"media"}, "acknowledgeAbuse": {"true"}},
		header: map[string]string{"Accept-Encoding": "identity"}}
	want := http.StatusOK
	if offset > 0 || end < known.Size {
		q.header["Range"] = fmt.Sprintf("bytes=%d-%d", offset, end-1)
		want = http.StatusPartialContent
	}
	response, _, err := r.c.try(ctx, r.c.patience(), q)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != want || want == http.StatusPartialContent && !strings.HasPrefix(response.Header.Get("Content-Range"), fmt.Sprintf("bytes %d-", offset)) {
		_ = response.Body.Close()
		return nil, driveFailure{status: response.StatusCode, reason: "badRange"}
	}
	return driveDownload{ctx, response.Body}, nil
}

type driveDownload struct {
	ctx context.Context
	io.ReadCloser
}

func (d driveDownload) Read(p []byte) (int, error) {
	n, err := d.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		if err = d.ctx.Err(); err == nil {
			err = errDriveUnreachable
		}
	}
	return n, err
}

// A listing can still place a file inside the repository after it or an ancestor moved.
// A mutation by ID would follow it, so check the entire path against current metadata.
func (r *driveRoot) recheckPath(ctx context.Context, file driveFile, expectedParents []string) error {
	// A later Get may have learned that the file moved to another backup.
	if !slices.Equal(file.Parents, expectedParents) {
		return errDriveForeign
	}
	path := []driveFile{file}
	for file.Parents[0] != r.id {
		parent, ok := r.lookup(file.Parents[0])
		if !ok || len(parent.Parents) != 1 || len(path) >= driveMaxDepth {
			return errDriveForeign
		}
		path = append(path, parent)
		file = parent
	}
	if _, err := r.Root(ctx); err != nil {
		return err
	}
	for i, entry := range slices.Backward(path) {
		current, err := r.c.get(ctx, entry.ID)
		if i > 0 && errors.Is(err, os.ErrNotExist) {
			return errDriveForeign
		}
		if err != nil {
			return err
		}
		if !r.marked(current) || current.Trashed || !slices.Equal(current.Parents, entry.Parents) {
			return errDriveForeign
		}
	}
	return nil
}

func (r *driveRoot) Rename(ctx context.Context, f driveFile, name string) error {
	known, err := r.check(ctx, f.ID)
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(map[string]string{"name": name})
	var reply driveFileJSON
	q := driveJSONRequest(http.MethodPatch, r.c.fileURL(f.ID), bytes.NewReader(raw))
	q.recheck = func() error { return r.recheckPath(ctx, known, f.Parents) }
	if err := r.c.call(ctx, q, &reply); err != nil {
		return err
	}
	renamed := reply.file()
	if renamed.ID != f.ID || renamed.Name != name || !r.marked(renamed) || renamed.Trashed || !slices.Equal(renamed.Parents, known.Parents) {
		return errDriveForeign
	}
	r.remember(renamed)
	r.c.changed(renamed, false)
	return nil
}

// Delete removes a file for good, with everything inside when it is a folder. A missing file is success.
func (r *driveRoot) Delete(ctx context.Context, f driveFile) error {
	known, err := r.check(ctx, f.ID)
	if err != nil {
		return err
	}
	_, _, err = r.c.try(ctx, r.c.patience(), driveRequest{method: http.MethodDelete, url: r.c.fileURL(f.ID),
		recheck: func() error { return r.recheckPath(ctx, known, f.Parents) }})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	r.c.changed(known, true)
	return nil
}
