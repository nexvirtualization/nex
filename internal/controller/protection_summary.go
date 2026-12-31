// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func (c *Controller) protectionSummary(w http.ResponseWriter, r *http.Request, _, _ string) {
	cluster := r.PathValue("id")
	if r.URL.RawQuery != "" {
		fail(w, 400, "unexpected query")
		return
	}
	host, fallback, ok := c.backupReadHost(w, cluster)
	if !ok {
		return
	}
	ttl := c.protectionTTL
	if ttl > 0 {
		c.protection.mu.Lock()
		// A summary another host built is not reused once the read host changes.
		cached := c.protection.entries[cluster]
		if cached != nil && cached.out.AnsweredBy == host {
			age := time.Since(cached.fetchedAt)
			if age < ttl {
				out := cached.out
				c.protection.mu.Unlock()
				write(w, 200, out)
				return
			}
			// Stale-while-revalidate up to 4x TTL so reads stay <150 ms while refreshing in background.
			if age < ttl*4 {
				out := cached.out
				if !cached.refreshing {
					cached.refreshing = true
					c.bgWG.Add(1)
					go c.refreshProtectionSummaryAsync(cluster, host)
				}
				c.protection.mu.Unlock()
				write(w, 200, out)
				return
			}
		}
		c.protection.mu.Unlock()
	}
	status, body, _, ok := c.askBackupRead(w, r, host, fallback, "/protection-summary", nil, "protection summary")
	if !ok {
		return
	}
	if status != 200 {
		fail(w, 503, "protection summary unavailable")
		return
	}
	var out protocol.ProtectionSummary
	if json.Unmarshal(body, &out) != nil || !out.ValidFor(cluster) {
		fail(w, 502, "invalid protection summary")
		return
	}
	if ttl > 0 {
		c.protection.mu.Lock()
		if c.protection.entries == nil {
			c.protection.entries = map[string]*cachedProtectionSummary{}
		}
		c.protection.entries[cluster] = &cachedProtectionSummary{out: out, fetchedAt: time.Now()}
		c.protection.mu.Unlock()
	}
	write(w, 200, out)
}

func (c *Controller) refreshProtectionSummaryAsync(cluster, host string) {
	defer c.bgWG.Done()
	defer func() {
		c.protection.mu.Lock()
		if e := c.protection.entries[cluster]; e != nil {
			e.refreshing = false
		}
		c.protection.mu.Unlock()
	}()
	baseCtx := c.stopCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, statsQueryWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "/protection-summary", nil)
	if err != nil {
		return
	}
	rw := &discardResponseWriter{header: make(http.Header)}
	status, body, _, ok := c.askAgent(rw, req, host, "/protection-summary", nil, "protection summary")
	if !ok || status != 200 {
		return
	}
	var out protocol.ProtectionSummary
	if json.Unmarshal(body, &out) != nil || !out.ValidFor(cluster) {
		return
	}
	c.protection.mu.Lock()
	if c.protection.entries == nil {
		c.protection.entries = map[string]*cachedProtectionSummary{}
	}
	c.protection.entries[cluster] = &cachedProtectionSummary{out: out, fetchedAt: time.Now()}
	c.protection.mu.Unlock()
}

type discardResponseWriter struct {
	header http.Header
	status int
}

func (d *discardResponseWriter) Header() http.Header         { return d.header }
func (d *discardResponseWriter) WriteHeader(status int)      { d.status = status }
func (d *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
