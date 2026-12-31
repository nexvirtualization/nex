// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func decodeErrorField(t *testing.T, body []byte) string {
	t.Helper()
	var resp map[string]string
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("error response JSON %q: %v", string(body), err)
	}
	return resp["error"]
}

func TestReportAcceptsUnknownFieldsButRejectsMultipleJSONValuesAndMalformedOrOversizedBody(t *testing.T) {
	l := newManagedLab(t)

	l.seq++
	plainTrailing := fmt.Sprintf(`{"version":%d,"sequence":%d} {}`, protocol.Version, l.seq)
	w := l.a.call(http.MethodPost, "/api/v1/agent/report", plainTrailing, l.cert, http.StatusBadRequest)
	if got := decodeErrorField(t, w.Body.Bytes()); got != "multiple JSON values" {
		t.Fatalf("plain trailing error = %q, want %q", got, "multiple JSON values")
	}

	// A newer Core's additive fields, at the top level or nested, do not cost it its report.
	l.seq++
	unknown := fmt.Sprintf(`{"version":%d,"sequence":%d,"surprise":true,"inventory":{"hostname":"core","surprise":1}}`, protocol.Version, l.seq)
	l.a.call(http.MethodPost, "/api/v1/agent/report", unknown, l.cert, http.StatusOK)

	// An operator's unknown field is still a mistake and is refused.
	w = l.a.call(http.MethodPost, "/api/v1/storage", `{"request_id":"r","cluster_id":"c","host_id":"h","name":"n","path":"/x","surprise":true}`, nil, http.StatusBadRequest)
	if got := decodeErrorField(t, w.Body.Bytes()); got != `invalid JSON request: unknown field "surprise"` {
		t.Fatalf("operator unknown field error = %q", got)
	}

	w = l.a.call(http.MethodPost, "/api/v1/agent/report", `{"version":1,`, l.cert, http.StatusBadRequest)
	if got := decodeErrorField(t, w.Body.Bytes()); got != "invalid JSON request" {
		t.Fatalf("malformed error = %q, want %q", got, "invalid JSON request")
	}

	oversized := `{"version":1,"sequence":1,"inventory":{"hostname":"` + strings.Repeat("a", (16<<20)+1) + `"}}`
	w = l.a.call(http.MethodPost, "/api/v1/agent/report", oversized, l.cert, http.StatusBadRequest)
	if got := decodeErrorField(t, w.Body.Bytes()); got != "invalid JSON request" {
		t.Fatalf("oversized error = %q, want %q", got, "invalid JSON request")
	}
}
