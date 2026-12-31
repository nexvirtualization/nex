// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func (s *Service) coreOperations(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && !strictDiagnosticsRequest(w, r) {
		return
	}
	request := r.Clone(r.Context())
	address := *r.URL
	address.Path = "/operations" + strings.TrimPrefix(address.Path, "/api/local/v1/operations")
	request.URL = &address
	agent.OperationsHandler(s.cfg.AgentStateDir).ServeHTTP(w, request)
}

// strictDiagnosticsRequest refuses an operator's diagnostics request that carries unknown
// fields. Core's operations engine accepts them, because it also serves the stats channel.
func strictDiagnosticsRequest(w http.ResponseWriter, r *http.Request) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, protocol.OperationsRequestBytes))
	if err == nil {
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		err = decoder.Decode(&protocol.DiagnosticsRequest{})
	}
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid operations request")
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return true
}
