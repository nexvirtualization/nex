// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"net/http"
	"slices"
	"sync"
)

var (
	registryMu      sync.RWMutex
	routeGroups     []func(*Service, *http.ServeMux)
	peerProxyGroups []func(*Service, *http.ServeMux)
)

// registerRoutes adds a route registration callback invoked from Service.Handler().
// Feature files call this in init() so they never need to edit service.go.
func registerRoutes(fn func(*Service, *http.ServeMux)) {
	registryMu.Lock()
	routeGroups = append(routeGroups, fn)
	registryMu.Unlock()
}

// handlePeerProxy registers one internal master->member proxy route without embedding a
// client-facing literal "METHOD /path" pattern in localcore source.
func handlePeerProxy(m *http.ServeMux, method, path string, h http.HandlerFunc) {
	m.HandleFunc(method+" "+path, h)
}

// registerPeerProxyRoutes adds routes served on the authenticated master->member peer proxy
// listener (/api/v1/cluster/host-proxy/...).
func registerPeerProxyRoutes(fn func(*Service, *http.ServeMux)) {
	registryMu.Lock()
	peerProxyGroups = append(peerProxyGroups, fn)
	registryMu.Unlock()
}

func (s *Service) mountRegisteredRoutes(m *http.ServeMux) {
	registryMu.RLock()
	groups := slices.Clone(routeGroups)
	registryMu.RUnlock()
	for _, fn := range groups {
		fn(s, m)
	}
}

func (s *Service) peerProxyHandler() http.Handler {
	m := http.NewServeMux()
	registryMu.RLock()
	groups := slices.Clone(peerProxyGroups)
	registryMu.RUnlock()
	for _, fn := range groups {
		fn(s, m)
	}
	return m
}
