// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/websecurity"
)

type sqlQuerier interface {
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// Brotli and gzip compression

var (
	brotliPool = sync.Pool{New: func() any { return brotli.NewWriterLevel(io.Discard, 4) }}
	gzipPool   = sync.Pool{New: func() any { w, _ := gzip.NewWriterLevel(io.Discard, gzip.DefaultCompression); return w }}
)

func negotiateEncoding(header string) string {
	if header == "" {
		return ""
	}
	brQ, gzipQ := -1.0, -1.0
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		enc, params, _ := strings.Cut(part, ";")
		enc = strings.ToLower(strings.TrimSpace(enc))
		if enc != "br" && enc != "gzip" {
			continue
		}
		q := 1.0
		invalid := false
		for _, param := range strings.Split(params, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err != nil || parsed < 0 || parsed > 1 {
					invalid = true
					break
				}
				q = parsed
			}
		}
		if invalid || q <= 0 {
			continue
		}
		if enc == "br" && q > brQ {
			brQ = q
		} else if enc == "gzip" && q > gzipQ {
			gzipQ = q
		}
	}
	if brQ > 0 && brQ >= gzipQ {
		return "br"
	}
	if gzipQ > 0 {
		return "gzip"
	}
	return ""
}

func compressibleContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
	switch ct {
	case "application/json", "text/html", "text/css", "text/javascript", "application/javascript",
		"image/svg+xml", "text/plain", "application/xml", "text/xml":
		return true
	}
	return strings.HasSuffix(ct, "+json") || strings.HasSuffix(ct, "+xml")
}

func addVary(h http.Header, token string) {
	for _, existing := range h.Values("Vary") {
		for _, part := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return
			}
		}
	}
	h.Add("Vary", token)
}

type compressResponseWriter struct {
	w        http.ResponseWriter
	encoding string
	headOnly bool
	decided  bool
	active   bool
	br       *brotli.Writer
	gz       *gzip.Writer
	status   int
}

func (cw *compressResponseWriter) Header() http.Header { return cw.w.Header() }

func (cw *compressResponseWriter) decide(status int, sniff []byte) {
	if cw.decided {
		return
	}
	cw.decided = true
	if status == 0 {
		status = http.StatusOK
	}
	cw.status = status
	h := cw.w.Header()
	if status < 200 || status == http.StatusNoContent || status == http.StatusNotModified ||
		status == http.StatusPartialContent || h.Get("Content-Range") != "" ||
		h.Get("Content-Encoding") != "" || h.Get("Upgrade") != "" {
		cw.w.WriteHeader(status)
		return
	}
	ct := h.Get("Content-Type")
	if ct == "" && len(sniff) > 0 {
		ct = http.DetectContentType(sniff)
		h.Set("Content-Type", ct)
	}
	if !compressibleContentType(ct) {
		cw.w.WriteHeader(status)
		return
	}
	addVary(h, "Accept-Encoding")
	if cw.encoding == "" || cw.headOnly {
		cw.w.WriteHeader(status)
		return
	}
	h.Set("Content-Encoding", cw.encoding)
	h.Del("Content-Length")
	cw.active = true
	if cw.encoding == "br" {
		cw.br = brotliPool.Get().(*brotli.Writer)
		cw.br.Reset(cw.w)
	} else {
		cw.gz = gzipPool.Get().(*gzip.Writer)
		cw.gz.Reset(cw.w)
	}
	cw.w.WriteHeader(status)
}

func (cw *compressResponseWriter) WriteHeader(status int) {
	cw.decide(status, nil)
}

func (cw *compressResponseWriter) Write(p []byte) (int, error) {
	if !cw.decided {
		cw.decide(http.StatusOK, p)
	}
	if !cw.active {
		return cw.w.Write(p)
	}
	if cw.br != nil {
		return cw.br.Write(p)
	}
	return cw.gz.Write(p)
}

func (cw *compressResponseWriter) Flush() {
	if cw.br != nil {
		_ = cw.br.Flush()
	} else if cw.gz != nil {
		_ = cw.gz.Flush()
	}
	if f, ok := cw.w.(http.Flusher); ok {
		f.Flush()
	}
}

func (cw *compressResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := cw.w.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("hijack unsupported")
}

func (cw *compressResponseWriter) Unwrap() http.ResponseWriter { return cw.w }

func (cw *compressResponseWriter) close() {
	if cw.br != nil {
		_ = cw.br.Close()
		cw.br.Reset(io.Discard)
		brotliPool.Put(cw.br)
		cw.br = nil
	}
	if cw.gz != nil {
		_ = cw.gz.Close()
		cw.gz.Reset(io.Discard)
		gzipPool.Put(cw.gz)
		cw.gz = nil
	}
}

func compressMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "" ||
			r.URL.Path == "/source" || r.URL.Path == "/api/v1/events" ||
			strings.HasPrefix(r.URL.Path, "/api/v1/agent/media/") {
			next.ServeHTTP(w, r)
			return
		}
		enc := negotiateEncoding(r.Header.Get("Accept-Encoding"))
		cw := &compressResponseWriter{
			w:        w,
			encoding: enc,
			headOnly: r.Method == http.MethodHead,
		}
		defer cw.close()
		next.ServeHTTP(cw, r)
	})
}

// ETag and If-None-Match for polled JSON endpoints

func etagMatches(header, etag string) bool {
	if header == "" || etag == "" {
		return false
	}
	norm := strings.TrimPrefix(strings.TrimSpace(etag), "W/")
	for _, candidate := range strings.Split(header, ",") {
		c := strings.TrimSpace(candidate)
		if c == "*" {
			return true
		}
		if strings.TrimPrefix(c, "W/") == norm {
			return true
		}
	}
	return false
}

// computeETag returns a weak validator so identity, gzip, and brotli representations of the
// same body share a valid RFC 9110 §8.8.3.3 ETag.
func computeETag(b []byte) string {
	sum := sha256.Sum256(b)
	return `W/"` + hex.EncodeToString(sum[:16]) + `"`
}

// etagEligibleAPI uses an explicit allowlist of polled/read JSON endpoints so sensitive or
// streaming routes never buffer or advertise ETags by accident.
func etagEligibleAPI(r *http.Request) bool {
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || r.Header.Get("Upgrade") != "" {
		return false
	}
	p := r.URL.Path
	switch p {
	case "/api/v1/state", "/api/v1/sites", "/api/v1/clusters", "/api/v1/hosts",
		"/api/v1/vms", "/api/v1/storage", "/api/v1/networks", "/api/v1/media",
		"/api/v1/bonds", "/api/v1/operations", "/api/v1/audit", "/api/v1/permissions":
		return true
	}
	if strings.HasPrefix(p, "/api/v1/clusters/") {
		rest := strings.TrimPrefix(p, "/api/v1/clusters/")
		_, tail, ok := strings.Cut(rest, "/")
		if !ok {
			return false
		}
		switch tail {
		case "apps", "apps/catalogue", "protection-summary", "members", "ha",
			"updates", "recovery", "backup-repositories", "backup-policies",
			"snapshot-policies", "backup-catalog", "backup-runs":
			return true
		}
	}
	if strings.HasPrefix(p, "/api/v1/vms/") {
		rest := strings.TrimPrefix(p, "/api/v1/vms/")
		_, tail, ok := strings.Cut(rest, "/")
		if ok && tail == "snapshots" {
			return true
		}
	}
	return false
}

type etagCaptureWriter struct {
	w      http.ResponseWriter
	header http.Header
	status int
	buf    bytes.Buffer
	bypass bool
}

const etagBufferLimit = 16 << 20

func (ew *etagCaptureWriter) Header() http.Header { return ew.header }

func (ew *etagCaptureWriter) WriteHeader(status int) {
	if ew.status != 0 {
		return
	}
	ew.status = status
	if status != http.StatusOK || !strings.HasPrefix(ew.header.Get("Content-Type"), "application/json") {
		ew.bypass = true
		copyHeaders(ew.w.Header(), ew.header)
		ew.w.WriteHeader(status)
	}
}

func (ew *etagCaptureWriter) Write(p []byte) (int, error) {
	if ew.status == 0 {
		ew.WriteHeader(http.StatusOK)
	}
	if ew.bypass {
		return ew.w.Write(p)
	}
	if ew.buf.Len()+len(p) > etagBufferLimit {
		ew.bypass = true
		copyHeaders(ew.w.Header(), ew.header)
		ew.w.WriteHeader(ew.status)
		if ew.buf.Len() > 0 {
			_, _ = ew.w.Write(ew.buf.Bytes())
			ew.buf.Reset()
		}
		return ew.w.Write(p)
	}
	return ew.buf.Write(p)
}

func (ew *etagCaptureWriter) Unwrap() http.ResponseWriter { return ew.w }

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		dst[k] = append([]string(nil), vals...)
	}
}

// computeResponseETag hashes the response body together with pagination metadata headers
// so two identical bodies (for example empty scoped pages []) with different X-Has-More or
// X-Next-Cursor headers never collide on a 304 Not Modified.
func computeResponseETag(body []byte, h http.Header) string {
	hasMore := h.Get("X-Has-More")
	nextCursor := h.Get("X-Next-Cursor")
	opsHasMore := h.Get("X-Operations-Has-More")
	opsNextCursor := h.Get("X-Operations-Next-Cursor")
	if hasMore == "" && nextCursor == "" && opsHasMore == "" && opsNextCursor == "" {
		return computeETag(body)
	}
	hash := sha256.New()
	_, _ = hash.Write(body)
	for _, v := range []string{hasMore, nextCursor, opsHasMore, opsNextCursor} {
		_, _ = hash.Write([]byte{0})
		_, _ = hash.Write([]byte(v))
	}
	sum := hash.Sum(nil)
	return `W/"` + hex.EncodeToString(sum[:16]) + `"`
}

func etagMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !etagEligibleAPI(r) {
			next.ServeHTTP(w, r)
			return
		}
		ew := &etagCaptureWriter{w: w, header: make(http.Header)}
		next.ServeHTTP(ew, r)
		if ew.bypass {
			return
		}
		if ew.status == 0 {
			ew.status = http.StatusOK
		}
		body := ew.buf.Bytes()
		etag := ew.header.Get("ETag")
		if etag == "" {
			etag = computeResponseETag(body, ew.header)
		}
		copyHeaders(w.Header(), ew.header)
		w.Header().Set("ETag", etag)
		// Preserve Cache-Control: no-store set by websecurity.Headers or the handler so
		// browsers never persist API inventories, VM specs, or audit logs to disk cache;
		// clients revalidate via explicit If-None-Match in memory.
		if etagMatches(r.Header.Get("If-None-Match"), etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(ew.status)
		if r.Method != http.MethodHead {
			_, _ = w.Write(body)
		}
	})
}

// Static files with ETag and Cache-Control

type staticETagEntry struct {
	modTime time.Time
	size    int64
	etag    string
}

type staticFileServer struct {
	root string
	mu   sync.RWMutex
	tags map[string]staticETagEntry
}

func newStaticFileServer(root string) http.Handler {
	return &staticFileServer{root: root, tags: map[string]staticETagEntry{}}
}

func staticCacheControl(reqPath string) string {
	switch {
	case strings.HasPrefix(reqPath, "/chunks/"):
		return "public, max-age=31536000, immutable"
	case strings.HasPrefix(reqPath, "/fonts/"),
		strings.HasPrefix(reqPath, "/guest-os/"):
		return "public, max-age=86400"
	}
	switch strings.ToLower(path.Ext(reqPath)) {
	case ".svg", ".png", ".ico", ".woff", ".woff2", ".ttf":
		return "public, max-age=86400"
	default:
		return "no-cache"
	}
}

func (s *staticFileServer) fileETag(fullPath string, info os.FileInfo) string {
	s.mu.RLock()
	entry, ok := s.tags[fullPath]
	s.mu.RUnlock()
	if ok && entry.size == info.Size() && entry.modTime.Equal(info.ModTime()) {
		return entry.etag
	}
	f, err := os.Open(fullPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	etag := `W/"` + hex.EncodeToString(h.Sum(nil)[:16]) + `"`
	s.mu.Lock()
	s.tags[fullPath] = staticETagEntry{modTime: info.ModTime(), size: info.Size(), etag: etag}
	s.mu.Unlock()
	return etag
}

func (s *staticFileServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.root == "" {
		http.NotFound(w, r)
		return
	}
	clean := path.Clean("/" + r.URL.Path)
	rel := strings.TrimPrefix(clean, "/")
	full := filepath.Join(s.root, filepath.FromSlash(rel))
	rootClean := filepath.Clean(s.root)
	if full != rootClean && !strings.HasPrefix(full, rootClean+string(os.PathSeparator)) {
		http.NotFound(w, r)
		return
	}
	info, err := os.Stat(full)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if info.IsDir() {
		full = filepath.Join(full, "index.html")
		clean = path.Join(clean, "index.html")
		info, err = os.Stat(full)
		if err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
	}
	f, err := os.Open(full)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	if clean == "/index.html" && websecurity.ServeUIIndex(w, r, f) {
		return
	}
	w.Header().Set("Cache-Control", staticCacheControl(clean))
	if etag := s.fileETag(full, info); etag != "" {
		w.Header().Set("ETag", etag)
		if r.Header.Get("Range") == "" && etagMatches(r.Header.Get("If-None-Match"), etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	serveReq := r
	if r.Header.Get("Range") != "" && (r.Header.Get("If-None-Match") != "" || r.Header.Get("If-Modified-Since") != "") {
		cp := r.Clone(r.Context())
		cp.Header.Del("If-None-Match")
		cp.Header.Del("If-Modified-Since")
		serveReq = cp
	}
	http.ServeContent(w, serveReq, info.Name(), info.ModTime(), f)
}

// In-memory cache of parsed inventory

type cachedInventory struct {
	raw        string
	inv        protocol.Inventory
	structHash [32]byte
	appsHash   [32]byte
}

type inventoryCache struct {
	mu      sync.RWMutex
	entries map[string]cachedInventory
}

// structuralInventoryHashes hashes the inventory excluding volatile per-heartbeat fields
// (ObservedAt, UptimeSeconds, CurrentUsage, Checks[].ObservedAt) so routine heartbeats
// with unchanged health/state do not trigger SSE storms.
func structuralInventoryHashes(inv protocol.Inventory) (structHash, appsHash [32]byte) {
	copyInv := inv
	copyInv.ObservedAt = time.Time{}
	copyInv.UptimeSeconds = 0
	copyInv.CurrentUsage = nil
	if len(inv.Checks) > 0 {
		checks := slices.Clone(inv.Checks)
		for i := range checks {
			checks[i].ObservedAt = time.Time{}
			checks[i].LastSuccess = nil
		}
		copyInv.Checks = checks
	}
	if len(inv.VMs) > 0 {
		vms := slices.Clone(inv.VMs)
		for i := range vms {
			vms[i].Usage = nil
		}
		copyInv.VMs = vms
	}
	if b, err := json.Marshal(copyInv); err == nil {
		structHash = sha256.Sum256(b)
	}
	if inv.Managed != nil && inv.Managed.Apps != nil {
		if b, err := json.Marshal(inv.Managed.Apps); err == nil {
			appsHash = sha256.Sum256(b)
		}
	}
	return structHash, appsHash
}

func (ic *inventoryCache) getOrParse(hostID, raw string) (protocol.Inventory, error) {
	if raw == "" {
		return protocol.Inventory{}, nil
	}
	ic.mu.RLock()
	if e, ok := ic.entries[hostID]; ok && e.raw == raw {
		ic.mu.RUnlock()
		return e.inv, nil
	}
	ic.mu.RUnlock()
	var inv protocol.Inventory
	if err := json.Unmarshal([]byte(raw), &inv); err != nil {
		return protocol.Inventory{}, err
	}
	sh, ah := structuralInventoryHashes(inv)
	ic.mu.Lock()
	if ic.entries == nil {
		ic.entries = map[string]cachedInventory{}
	}
	ic.entries[hostID] = cachedInventory{raw: raw, inv: inv, structHash: sh, appsHash: ah}
	ic.mu.Unlock()
	return inv, nil
}

// set stores the latest parsed inventory and reports whether structural inventory or apps state
// changed compared to the previously cached report for hostID.
func (ic *inventoryCache) set(hostID, raw string, inv protocol.Inventory) (structChanged, appsChanged bool) {
	sh, ah := structuralInventoryHashes(inv)
	ic.mu.Lock()
	if ic.entries == nil {
		ic.entries = map[string]cachedInventory{}
	}
	prev, hadPrev := ic.entries[hostID]
	ic.entries[hostID] = cachedInventory{raw: raw, inv: inv, structHash: sh, appsHash: ah}
	ic.mu.Unlock()
	if !hadPrev {
		return true, inv.Managed != nil && inv.Managed.Apps != nil
	}
	return prev.structHash != sh, prev.appsHash != ah
}

func (ic *inventoryCache) forget(hostID string) {
	ic.mu.Lock()
	delete(ic.entries, hostID)
	ic.mu.Unlock()
}

// Host summaries for ?fields=summary

func summarizeInventory(inv *protocol.Inventory) *protocol.Inventory {
	if inv == nil {
		return nil
	}
	out := &protocol.Inventory{
		CurrentUsage:   inv.CurrentUsage,
		ObservedAt:     inv.ObservedAt,
		Hostname:       inv.Hostname,
		CPUModel:       inv.CPUModel,
		CPUCount:       inv.CPUCount,
		MemoryBytes:    inv.MemoryBytes,
		Virtualization: inv.Virtualization,
		OSVersion:      inv.OSVersion,
		AgentVersion:   inv.AgentVersion,
		NICs:           inv.NICs,
		UptimeSeconds:  inv.UptimeSeconds,
		Checks:         inv.Checks,
		Image:          inv.Image,
	}
	if mn := inv.ManagementNetwork; mn != nil && mn.Stage == protocol.ManagementNetworkApplied {
		out.ManagementNetwork = &protocol.ManagementNetworkStatus{
			Revision:         mn.Revision,
			Stage:            mn.Stage,
			OperationID:      mn.OperationID,
			Deadline:         mn.Deadline,
			WindowSeconds:    mn.WindowSeconds,
			SecondsRemaining: mn.SecondsRemaining,
			LastError:        mn.LastError,
			ObservedAt:       mn.ObservedAt,
		}
	}
	if m := inv.Managed; m != nil {
		var sm protocol.ManagedState
		hasAny := false
		if len(m.DiskMigrations) > 0 {
			sm.DiskMigrations = m.DiskMigrations
			hasAny = true
		}
		if len(m.ISODownloads) > 0 {
			sm.ISODownloads = m.ISODownloads
			hasAny = true
		}
		if len(m.ClusterVMMigrations) > 0 {
			sm.ClusterVMMigrations = m.ClusterVMMigrations
			hasAny = true
		}
		if len(m.ClusterVMCrossSite) > 0 {
			sm.ClusterVMCrossSite = m.ClusterVMCrossSite
			hasAny = true
		}
		if m.ClusterConvergence != nil {
			sm.ClusterConvergence = m.ClusterConvergence
			hasAny = true
		}
		if len(m.StorageInitializations) > 0 {
			sm.StorageInitializations = m.StorageInitializations
			hasAny = true
		}
		if len(m.BondNetworkOperations) > 0 {
			sm.BondNetworkOperations = m.BondNetworkOperations
			hasAny = true
		}
		if hasAny {
			out.Managed = &sm
		}
	}
	return out
}

// Server-sent events

var (
	sseWriteTimeout      = 15 * time.Second
	sseKeepaliveInterval = 25 * time.Second
	sseRecheckInterval   = 10 * time.Second
)

type ssePendingKey struct {
	siteID    string
	clusterID string
	topic     string
}

type sseSubscriber struct {
	ch      chan struct{}
	access  accountAccess
	seq     uint64
	pending map[ssePendingKey]struct{}
}

type eventHub struct {
	mu          sync.Mutex
	subscribers map[*sseSubscriber]struct{}
}

// publish broadcasts global changes (for example, site creation) to full-access subscribers.
func (h *eventHub) publish(topics ...string) {
	h.publishScoped("", "", topics...)
}

// publishScoped delivers coarse topic notifications only to subscribers whose access covers
// (siteID, clusterID). When both siteID and clusterID are empty, only full-access subscribers
// receive the notification so scoped accounts never observe cross-cluster activity.
func (h *eventHub) publishScoped(siteID, clusterID string, topics ...string) {
	if len(topics) == 0 {
		return
	}
	h.mu.Lock()
	for sub := range h.subscribers {
		if !sseAccessCovers(sub.access, siteID, clusterID) {
			continue
		}
		if sub.pending == nil {
			sub.pending = map[ssePendingKey]struct{}{}
		}
		for _, t := range topics {
			sub.pending[ssePendingKey{siteID: siteID, clusterID: clusterID, topic: t}] = struct{}{}
		}
		select {
		case sub.ch <- struct{}{}:
		default:
		}
	}
	h.mu.Unlock()
}

func sseAccessCovers(access accountAccess, siteID, clusterID string) bool {
	if access.FullAccess {
		return true
	}
	if siteID == "" && clusterID == "" {
		return false
	}
	if clusterID != "" {
		return access.covers(siteID, clusterID)
	}
	for _, entry := range access.Access {
		if entry.Scope.SiteID == "" && entry.Scope.ClusterID == "" {
			return true
		}
		if entry.Scope.SiteID == siteID {
			return true
		}
	}
	return false
}

func (h *eventHub) subscribe(access accountAccess) (*sseSubscriber, uint64) {
	sub := &sseSubscriber{
		ch:      make(chan struct{}, 1),
		access:  access,
		pending: map[ssePendingKey]struct{}{},
	}
	h.mu.Lock()
	if h.subscribers == nil {
		h.subscribers = map[*sseSubscriber]struct{}{}
	}
	h.subscribers[sub] = struct{}{}
	h.mu.Unlock()
	return sub, 0
}

func (h *eventHub) updateAccess(sub *sseSubscriber, access accountAccess) {
	h.mu.Lock()
	sub.access = access
	for k := range sub.pending {
		if !sseAccessCovers(access, k.siteID, k.clusterID) {
			delete(sub.pending, k)
		}
	}
	h.mu.Unlock()
}

// drain updates sub's access snapshot, filters any queued notifications against that latest
// access scope, clears the queue, and advances the subscriber-local version only when at least
// one still-authorized topic remains.
func (h *eventHub) drain(sub *sseSubscriber, access accountAccess) (uint64, []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	sub.access = access
	if len(sub.pending) == 0 {
		return sub.seq, nil
	}
	topicSet := map[string]struct{}{}
	for k := range sub.pending {
		if sseAccessCovers(access, k.siteID, k.clusterID) {
			topicSet[k.topic] = struct{}{}
		}
	}
	clear(sub.pending)
	if len(topicSet) == 0 {
		return sub.seq, nil
	}
	topics := make([]string, 0, len(topicSet))
	for t := range topicSet {
		topics = append(topics, t)
	}
	slices.Sort(topics)
	sub.seq++
	return sub.seq, topics
}

func (h *eventHub) unsubscribe(sub *sseSubscriber) {
	h.mu.Lock()
	delete(h.subscribers, sub)
	h.mu.Unlock()
}

// revalidateSSE checks that the subscriber's session or API token is still valid and the
// account is still enabled and authorized for inventory.read.
func (c *Controller) revalidateSSE(r *http.Request, user string) (accountAccess, bool) {
	bearer := bearerRequest(r)
	var authenticated bool
	var access accountAccess
	var accessErr error
	c.accessMu.RLock()
	if bearer {
		var tokenUser string
		tokenUser, _, _, authenticated = c.bearerAccount(r)
		if authenticated && tokenUser != user {
			authenticated = false
		}
	} else {
		authenticated = c.currentSession(r, user)
	}
	if authenticated {
		access, accessErr = c.accountAccess(user)
	}
	c.accessMu.RUnlock()
	if !authenticated || accessErr != nil || access.Disabled {
		return accountAccess{}, false
	}
	if bearer && !access.usesTokens() {
		return accountAccess{}, false
	}
	if !access.FullAccess && !slices.ContainsFunc(access.Access, func(e accessEntry) bool { return slices.Contains(e.Permissions, "inventory.read") }) {
		return accountAccess{}, false
	}
	return access, true
}

func (c *Controller) hostScope(hostID string) (siteID, clusterID string) {
	if hostID == "" {
		return "", ""
	}
	_ = c.readDB.QueryRow("SELECT p.site_id, h.cluster_id FROM hosts h JOIN clusters p ON p.id=h.cluster_id WHERE h.id=?", hostID).Scan(&siteID, &clusterID)
	return siteID, clusterID
}

func (c *Controller) clusterScope(clusterID string) (siteID string) {
	if clusterID == "" {
		return ""
	}
	_ = c.readDB.QueryRow("SELECT site_id FROM clusters WHERE id=?", clusterID).Scan(&siteID)
	return siteID
}

// events streams scope-filtered SSE notifications at GET /api/v1/events until the
// session or token expires or is revoked. Send only topic names and subscriber-local
// sequence numbers. Never include resource IDs or data.
func (c *Controller) events(w http.ResponseWriter, r *http.Request, user, csrf string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	if isHeadRequest(r) {
		w.WriteHeader(http.StatusOK)
		return
	}
	if _, ok := w.(http.Flusher); !ok {
		fail(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	access, hasAccess := requestAccountAccess(r)
	if !hasAccess {
		var ok bool
		access, ok = c.revalidateSSE(r, user)
		if !ok {
			fail(w, http.StatusUnauthorized, "session expired or invalid")
			return
		}
	}
	rc := http.NewResponseController(w)
	writeFrame := func(format string, args ...any) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout))
		_, err := fmt.Fprintf(w, format, args...)
		if err == nil {
			err = rc.Flush()
		}
		// Always clear the deadline after flushing so idle HTTP/2 streams are not reset before keepalive.
		_ = rc.SetWriteDeadline(time.Time{})
		return err == nil
	}

	sub, sentVersion := c.eventsHub.subscribe(access)
	defer c.eventsHub.unsubscribe(sub)

	w.WriteHeader(http.StatusOK)
	if !writeFrame("event: ready\ndata: {\"version\":%d}\n\n", sentVersion) {
		return
	}

	keepalive := time.NewTicker(sseKeepaliveInterval)
	defer keepalive.Stop()
	recheck := time.NewTicker(sseRecheckInterval)
	defer recheck.Stop()
	var debounce *time.Timer
	var debounceCh <-chan time.Time
	defer func() {
		if debounce != nil {
			debounce.Stop()
		}
	}()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-c.stop:
			return
		case <-recheck.C:
			nextAccess, ok := c.revalidateSSE(r, user)
			if !ok {
				return
			}
			c.eventsHub.updateAccess(sub, nextAccess)
		case <-sub.ch:
			if debounce == nil {
				debounce = time.NewTimer(150 * time.Millisecond)
				debounceCh = debounce.C
			}
		case <-debounceCh:
			debounce = nil
			debounceCh = nil
			nextAccess, ok := c.revalidateSSE(r, user)
			if !ok {
				return
			}
			ver, topics := c.eventsHub.drain(sub, nextAccess)
			if ver > sentVersion && len(topics) > 0 {
				sentVersion = ver
				payload, _ := json.Marshal(struct {
					Version uint64   `json:"version"`
					Topics  []string `json:"topics"`
				}{Version: ver, Topics: topics})
				if !writeFrame("event: change\ndata: %s\n\n", payload) {
					return
				}
			}
		case <-keepalive.C:
			nextAccess, ok := c.revalidateSSE(r, user)
			if !ok {
				return
			}
			c.eventsHub.updateAccess(sub, nextAccess)
			if !writeFrame(": keepalive\n\n") {
				return
			}
		}
	}
}

// In-memory catalogue and logo cache for the Core master

const catalogueCacheTTL = 5 * time.Minute

type cachedLogo struct {
	data        []byte
	contentType string
	digest      string
	etag        string
}

type cachedCatalogue struct {
	full      *protocol.AppsCatalogue
	commitKey string
	fetchedAt time.Time
	logos     map[string]cachedLogo // key: catalogueID + "/" + appID
}

type catalogueFlight struct {
	done  chan struct{}
	epoch uint64
	cat   *cachedCatalogue
	err   error
}

type catalogueCache struct {
	mu         sync.RWMutex
	entries    map[string]*cachedCatalogue
	flights    map[string]*catalogueFlight
	epoch      map[string]uint64
	refreshing map[string]int
}

func catalogueCommitKey(fetches []protocol.CatalogueStatus) string {
	if len(fetches) == 0 {
		return ""
	}
	parts := make([]string, 0, len(fetches))
	for _, s := range fetches {
		parts = append(parts, s.ID+"="+s.Commit+"@"+s.VerifiedAt.UTC().Format(time.RFC3339Nano))
	}
	slices.Sort(parts)
	return strings.Join(parts, ";")
}

func buildCachedCatalogue(clusterID string, cat *protocol.AppsCatalogue, commitKey string) *cachedCatalogue {
	if cat == nil {
		return &cachedCatalogue{
			full: &protocol.AppsCatalogue{
				Sources: []protocol.CatalogueStatus{},
				Entries: []protocol.CatalogueEntry{},
			},
			commitKey: commitKey,
			fetchedAt: time.Now(),
			logos:     map[string]cachedLogo{},
		}
	}
	logos := make(map[string]cachedLogo, len(cat.Entries))
	cloned := &protocol.AppsCatalogue{
		Sources: slices.Clone(cat.Sources),
		Entries: make([]protocol.CatalogueEntry, len(cat.Entries)),
		Shelf:   cat.Shelf,
		Sets:    slices.Clone(cat.Sets),
	}
	for i, e := range cat.Entries {
		if len(e.Logo) > 0 && (e.LogoType == "image/svg+xml" || e.LogoType == "image/png") {
			key := e.CatalogueID + "/" + e.AppID
			tag := e.Digest
			if tag == "" {
				sum := sha256.Sum256(e.Logo)
				tag = hex.EncodeToString(sum[:16])
			}
			logos[key] = cachedLogo{
				data:        bytes.Clone(e.Logo),
				contentType: e.LogoType,
				digest:      tag,
				etag:        `W/"` + tag + `"`,
			}
			e.LogoURL = "/api/v1/clusters/" + url.PathEscape(clusterID) + "/apps/catalogue/logos/" +
				url.PathEscape(e.CatalogueID) + "/" + url.PathEscape(e.AppID) + "?v=" + url.QueryEscape(tag)
		}
		cloned.Entries[i] = e
	}
	if commitKey == "" {
		commitKey = catalogueCommitKey(cat.Sources)
	}
	return &cachedCatalogue{
		full:      cloned,
		commitKey: commitKey,
		fetchedAt: time.Now(),
		logos:     logos,
	}
}

func shouldCacheCatalogue(cat *protocol.AppsCatalogue) bool {
	if cat == nil {
		return false
	}
	// Never cache a catalogue response when any source reported a fetch/verification error
	// (even if Core returned its last validated entries alongside the error).
	for _, s := range cat.Sources {
		if s.Error != "" {
			return false
		}
	}
	if len(cat.Entries) > 0 {
		return true
	}
	return len(cat.Sources) > 0 && cat.Sources[0].Commit != ""
}

func (cc *catalogueCache) get(clusterID, wantCommitKey string) (*cachedCatalogue, bool) {
	cc.mu.RLock()
	entry := cc.entries[clusterID]
	cc.mu.RUnlock()
	if entry == nil {
		return nil, false
	}
	if wantCommitKey != "" && entry.commitKey != "" && entry.commitKey != wantCommitKey {
		return nil, false
	}
	if time.Since(entry.fetchedAt) > catalogueCacheTTL {
		return entry, false
	}
	return entry, true
}

func (cc *catalogueCache) currentEpoch(clusterID string) uint64 {
	cc.mu.RLock()
	e := cc.epoch[clusterID]
	cc.mu.RUnlock()
	return e
}

func (cc *catalogueCache) putIfEpoch(clusterID string, wantEpoch uint64, entry *cachedCatalogue) {
	if entry == nil {
		return
	}
	cc.mu.Lock()
	if cc.epoch[clusterID] == wantEpoch && cc.refreshing[clusterID] == 0 {
		if cc.entries == nil {
			cc.entries = map[string]*cachedCatalogue{}
		}
		cc.entries[clusterID] = entry
	}
	cc.mu.Unlock()
}

func (cc *catalogueCache) beginRefresh(clusterID string) uint64 {
	cc.mu.Lock()
	if cc.epoch == nil {
		cc.epoch = map[string]uint64{}
	}
	if cc.refreshing == nil {
		cc.refreshing = map[string]int{}
	}
	cc.epoch[clusterID]++
	next := cc.epoch[clusterID]
	cc.refreshing[clusterID]++
	delete(cc.entries, clusterID)
	cc.mu.Unlock()
	return next
}

func (cc *catalogueCache) endRefresh(clusterID string, wantEpoch uint64, entry *cachedCatalogue) {
	cc.mu.Lock()
	if cc.refreshing[clusterID] > 0 {
		cc.refreshing[clusterID]--
	}
	if cc.epoch == nil {
		cc.epoch = map[string]uint64{}
	}
	if entry != nil && cc.epoch[clusterID] == wantEpoch && cc.refreshing[clusterID] == 0 {
		if cc.entries == nil {
			cc.entries = map[string]*cachedCatalogue{}
		}
		cc.entries[clusterID] = entry
		// Advance epoch on publish too so any GET that started during the refresh and
		// captured wantEpoch cannot overwrite the fresh catalogue if it finishes later.
		cc.epoch[clusterID]++
	} else {
		cc.epoch[clusterID]++
		delete(cc.entries, clusterID)
	}
	cc.mu.Unlock()
}

func (cc *catalogueCache) forget(clusterID string) uint64 {
	cc.mu.Lock()
	if cc.epoch == nil {
		cc.epoch = map[string]uint64{}
	}
	cc.epoch[clusterID]++
	next := cc.epoch[clusterID]
	delete(cc.entries, clusterID)
	cc.mu.Unlock()
	return next
}

func (c *Controller) clusterCatalogueCommitKey(clusterID string) string {
	var master string
	var invRaw sql.NullString
	err := c.readDB.QueryRow("SELECT p.master_host_id, h.inventory FROM clusters p LEFT JOIN hosts h ON h.id=p.master_host_id WHERE p.id=?", clusterID).Scan(&master, &invRaw)
	if err != nil || !invRaw.Valid {
		return ""
	}
	inv, err := c.invCache.getOrParse(master, invRaw.String)
	if err != nil || inv.Managed == nil || inv.Managed.Apps == nil {
		return ""
	}
	return catalogueCommitKey(inv.Managed.Apps.Fetches)
}

func (c *Controller) loadCachedCatalogue(w http.ResponseWriter, r *http.Request, clusterID string, refresh bool) (*cachedCatalogue, bool) {
	commitKey := c.clusterCatalogueCommitKey(clusterID)
	if !refresh {
		if entry, fresh := c.catalogues.get(clusterID, commitKey); fresh {
			return entry, true
		}
		// Singleflight non-refresh requests per cluster within the current invalidation epoch
		// so concurrent logo/catalogue loads trigger one Core round trip without joining a
		// flight started before a refresh invalidation.
		c.catalogues.mu.Lock()
		if c.catalogues.flights == nil {
			c.catalogues.flights = map[string]*catalogueFlight{}
		}
		curEpoch := c.catalogues.epoch[clusterID]
		if fl, ok := c.catalogues.flights[clusterID]; ok && fl.epoch == curEpoch {
			c.catalogues.mu.Unlock()
			select {
			case <-fl.done:
				if fl.cat != nil && c.catalogues.currentEpoch(clusterID) == fl.epoch {
					return fl.cat, true
				}
			case <-r.Context().Done():
				fail(w, http.StatusRequestTimeout, "request cancelled while loading catalogue")
				return nil, false
			}
			// Joined flight failed or was invalidated by a refresh; fetch directly without
			// calling forget() on a non-refresh read.
			startEpoch := c.catalogues.currentEpoch(clusterID)
			answer, ok := c.askApps(w, r, protocol.AppsRequestCatalogue, protocol.AppsQuery{})
			if !ok {
				return nil, false
			}
			built := buildCachedCatalogue(clusterID, answer.Catalogue, commitKey)
			if shouldCacheCatalogue(answer.Catalogue) {
				c.catalogues.putIfEpoch(clusterID, startEpoch, built)
			}
			return built, true
		}
		fl := &catalogueFlight{done: make(chan struct{}), epoch: curEpoch}
		c.catalogues.flights[clusterID] = fl
		c.catalogues.mu.Unlock()
		defer func() {
			c.catalogues.mu.Lock()
			if c.catalogues.flights[clusterID] == fl {
				delete(c.catalogues.flights, clusterID)
			}
			close(fl.done)
			c.catalogues.mu.Unlock()
		}()
		answer, ok := c.askApps(w, r, protocol.AppsRequestCatalogue, protocol.AppsQuery{})
		if !ok {
			return nil, false
		}
		built := buildCachedCatalogue(clusterID, answer.Catalogue, commitKey)
		if shouldCacheCatalogue(answer.Catalogue) {
			c.catalogues.putIfEpoch(clusterID, curEpoch, built)
		}
		fl.cat = built
		return built, true
	}
	// Evict any cached catalogue, bump epoch, and mark refresh in progress so concurrent GETs
	// cannot cache Core's pre-refresh catalogue while the refresh is downloading or after it fails.
	refreshEpoch := c.catalogues.beginRefresh(clusterID)
	answer, ok := c.askApps(w, r, protocol.AppsRequestCatalogue, protocol.AppsQuery{Refresh: refresh})
	if !ok {
		c.catalogues.endRefresh(clusterID, refreshEpoch, nil)
		return nil, false
	}
	built := buildCachedCatalogue(clusterID, answer.Catalogue, "")
	if shouldCacheCatalogue(answer.Catalogue) {
		c.catalogues.endRefresh(clusterID, refreshEpoch, built)
	} else {
		c.catalogues.endRefresh(clusterID, refreshEpoch, nil)
	}
	return built, true
}

func projectCatalogueResponse(cat *protocol.AppsCatalogue, q url.Values) (*protocol.AppsCatalogue, error) {
	if cat == nil {
		return &protocol.AppsCatalogue{Sources: []protocol.CatalogueStatus{}, Entries: []protocol.CatalogueEntry{}}, nil
	}
	// Keep inline logo bytes by default for backwards compatibility with existing clients;
	// clients using logo_url opt out via ?include_logos=0 or ?include_logos=false.
	rawInclude := strings.TrimSpace(q.Get("include_logos"))
	includeLogos := !(rawInclude == "0" || strings.EqualFold(rawInclude, "false"))
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))
	words := strings.Fields(search)
	category := strings.TrimSpace(q.Get("category"))
	source := strings.TrimSpace(q.Get("source"))
	sortBy := strings.TrimSpace(q.Get("sort"))
	limit := -1
	offset := 0
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 10000 {
			return nil, errors.New("limit must be a non-negative integer")
		}
		limit = n
	}
	if raw := q.Get("offset"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return nil, errors.New("offset must be a non-negative integer")
		}
		offset = n
	}

	filtered := make([]protocol.CatalogueEntry, 0, len(cat.Entries))
	for _, e := range cat.Entries {
		if category != "" && e.Category != category {
			continue
		}
		if source != "" && e.CatalogueID != source {
			continue
		}
		if len(words) > 0 {
			haystack := strings.ToLower(e.Name + " " + e.Summary + " " + e.Description + " " + e.Category + " " + e.Publisher + " " + strings.Join(e.Tags, " "))
			match := true
			for _, w := range words {
				if !strings.Contains(haystack, w) {
					match = false
					break
				}
			}
			if !match {
				continue
			}
		}
		if !includeLogos {
			e.Logo = nil
		}
		filtered = append(filtered, e)
	}

	switch sortBy {
	case "added":
		slices.SortFunc(filtered, func(a, b protocol.CatalogueEntry) int {
			if !a.AddedAt.Equal(b.AddedAt) {
				if a.AddedAt.After(b.AddedAt) {
					return -1
				}
				return 1
			}
			return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		})
	case "updated":
		slices.SortFunc(filtered, func(a, b protocol.CatalogueEntry) int {
			if !a.UpdatedAt.Equal(b.UpdatedAt) {
				if a.UpdatedAt.After(b.UpdatedAt) {
					return -1
				}
				return 1
			}
			return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		})
	case "name":
		slices.SortFunc(filtered, func(a, b protocol.CatalogueEntry) int {
			return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		})
	}

	total := len(filtered)
	paginated := limit >= 0 || offset > 0
	if offset > 0 {
		if offset >= len(filtered) {
			filtered = []protocol.CatalogueEntry{}
		} else {
			filtered = filtered[offset:]
		}
	}
	if limit >= 0 && limit < len(filtered) {
		filtered = filtered[:limit]
	}

	out := &protocol.AppsCatalogue{
		Sources: cat.Sources,
		Entries: filtered,
		Shelf:   cat.Shelf,
		Sets:    cat.Sets,
	}
	if paginated {
		out.Total = total
	}
	return out, nil
}

// appCatalogueLogo serves GET /api/v1/clusters/{id}/apps/catalogue/logos/{catalogue_id}/{app_id}.
func (c *Controller) appCatalogueLogo(w http.ResponseWriter, r *http.Request, user, csrf string) {
	clusterID := r.PathValue("id")
	catalogueID := r.PathValue("catalogue_id")
	appID := r.PathValue("app_id")
	if !nameValid(catalogueID) || !nameValid(appID) {
		fail(w, http.StatusBadRequest, "invalid catalogue or application id")
		return
	}
	cached, ok := c.loadCachedCatalogue(w, r, clusterID, false)
	if !ok {
		return
	}
	logo, exists := cached.logos[catalogueID+"/"+appID]
	if !exists || len(logo.data) == 0 {
		fail(w, http.StatusNotFound, "logo not found")
		return
	}
	if v := r.URL.Query().Get("v"); v != "" && v == logo.digest {
		w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "private, max-age=86400")
	}
	w.Header().Set("ETag", logo.etag)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox")
	if etagMatches(r.Header.Get("If-None-Match"), logo.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", logo.contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(logo.data)
}

// Protection summary cache with stale-while-revalidate

type cachedProtectionSummary struct {
	out        protocol.ProtectionSummary
	fetchedAt  time.Time
	refreshing bool
}

type protectionCache struct {
	mu      sync.Mutex
	entries map[string]*cachedProtectionSummary
}

func (pc *protectionCache) forget(clusterID string) {
	pc.mu.Lock()
	delete(pc.entries, clusterID)
	pc.mu.Unlock()
}

// Batched summaries for GET /api/v1/state

type dashboardState struct {
	Sites      []protocol.Site      `json:"sites"`
	Clusters   []protocol.Cluster   `json:"clusters"`
	Hosts      []protocol.Host      `json:"hosts"`
	VMs        []managedAppliance   `json:"vms"`
	Storage    []any                `json:"storage"`
	Networks   []any                `json:"networks"`
	Media      []any                `json:"media"`
	Operations []protocol.Operation `json:"operations"`
}

func (c *Controller) stateSummary(w http.ResponseWriter, r *http.Request, user, csrf string) {
	opLimit := 50
	if raw := r.URL.Query().Get("operations_limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 1000 {
			fail(w, http.StatusBadRequest, "operations_limit must be 0 to 1000")
			return
		}
		opLimit = n
	}
	tx, err := c.readDB.BeginTx(r.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		fail(w, http.StatusInternalServerError, "state lookup failed")
		return
	}
	defer tx.Rollback()

	sites, err := c.readSitesQ(tx)
	if err != nil {
		fail(w, http.StatusInternalServerError, "site lookup failed")
		return
	}
	clusters, err := c.readClustersQ(tx)
	if err != nil {
		fail(w, http.StatusInternalServerError, "cluster lookup failed")
		return
	}
	hosts, err := c.readHostsQ(tx, "", true)
	if err != nil {
		fail(w, http.StatusInternalServerError, "host lookup failed")
		return
	}
	vms, err := c.readAppliancesQ(tx)
	if err != nil {
		fail(w, http.StatusInternalServerError, "VM lookup failed")
		return
	}
	storage, err := c.readResourcesQ(tx, "storage-register")
	if err != nil {
		fail(w, http.StatusInternalServerError, "storage lookup failed")
		return
	}
	networks, err := c.readResourcesQ(tx, "network-register")
	if err != nil {
		fail(w, http.StatusInternalServerError, "network lookup failed")
		return
	}
	media, err := c.readResourcesQ(tx, "iso-import")
	if err != nil {
		fail(w, http.StatusInternalServerError, "media lookup failed")
		return
	}
	ops := []protocol.Operation{}
	if opLimit > 0 {
		access, hasAccess := requestAccountAccess(r)
		var hasMore bool
		var nextCursor string
		if hasAccess && !access.FullAccess {
			ops, hasMore, nextCursor, err = c.readOperationsScoped(tx, access, "", opLimit, "", "", "")
		} else {
			ops, hasMore, nextCursor, err = c.readOperationsPage(tx, "", opLimit, "", "", "")
		}
		if err != nil {
			fail(w, http.StatusInternalServerError, "operation lookup failed")
			return
		}
		w.Header().Set("X-Operations-Has-More", strconv.FormatBool(hasMore))
		if nextCursor != "" {
			w.Header().Set("X-Operations-Next-Cursor", nextCursor)
		}
	}
	write(w, http.StatusOK, dashboardState{
		Sites:      sites,
		Clusters:   clusters,
		Hosts:      hosts,
		VMs:        vms,
		Storage:    storage,
		Networks:   networks,
		Media:      media,
		Operations: ops,
	})
}

// Request context helpers

type accessCtxKey struct{}
type headCtxKey struct{}

func withAccountAccess(r *http.Request, access accountAccess) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), accessCtxKey{}, access))
}

func requestAccountAccess(r *http.Request) (accountAccess, bool) {
	a, ok := r.Context().Value(accessCtxKey{}).(accountAccess)
	return a, ok
}

func withHeadRequest(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), headCtxKey{}, true))
}

func isHeadRequest(r *http.Request) bool {
	v, _ := r.Context().Value(headCtxKey{}).(bool)
	return v
}
