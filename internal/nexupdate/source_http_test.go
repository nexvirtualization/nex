// SPDX-License-Identifier: AGPL-3.0-only
package nexupdate

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHTTPSourceBlob(t *testing.T) {
	const body = "0123456789"
	cases := []struct {
		name      string
		offset    int64
		validator string
		handler   http.HandlerFunc
		code      string
		partial   bool
		want      string
		etag      string
		ifRange   string
	}{
		{name: "206 honoured", offset: 4, validator: `"v1"`, partial: true, want: body[4:], etag: `"v1"`, ifRange: `"v1"`,
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("ETag", `"v1"`)
				w.Header().Set("Content-Range", "bytes 4-9/10")
				w.WriteHeader(http.StatusPartialContent)
				io.WriteString(w, body[4:])
			}},
		{name: "200 ignoring Range", offset: 4, want: body, etag: `"v1"`,
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("ETag", `"v1"`)
				io.WriteString(w, body)
			}},
		{name: "If-Range mismatch restarts", offset: 4, validator: `"old"`, want: body, ifRange: `"old"`,
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("If-Range") != `"new"` {
					io.WriteString(w, body)
					return
				}
				w.WriteHeader(http.StatusPartialContent)
			}},
		{name: "wrong Content-Range start", offset: 4, code: "source_unreachable",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Range", "bytes 0-9/10")
				w.WriteHeader(http.StatusPartialContent)
				io.WriteString(w, body)
			}},
		{name: "404", code: "metadata_missing",
			handler: func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }},
		{name: "416", offset: 10, code: "source_unreachable",
			handler: func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusRequestedRangeNotSatisfiable) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var gotRange, gotIfRange string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotRange, gotIfRange = r.Header.Get("Range"), r.Header.Get("If-Range")
				c.handler(w, r)
			}))
			defer srv.Close()
			rc, partial, etag, err := HTTPSource{Base: srv.URL + "/updates/"}.Blob(context.Background(), "blobs/x", c.offset, c.validator)
			if c.code != "" {
				wantCode(t, err, c.code)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer rc.Close()
			b, _ := io.ReadAll(rc)
			if string(b) != c.want || partial != c.partial || etag != c.etag {
				t.Fatalf("got %q partial=%v etag=%q", b, partial, etag)
			}
			if c.offset > 0 && gotRange != "bytes=4-" || c.offset == 0 && gotRange != "" {
				t.Fatalf("Range = %q", gotRange)
			}
			if gotIfRange != c.ifRange {
				t.Fatalf("If-Range = %q, want %q", gotIfRange, c.ifRange)
			}
		})
	}
}

func TestHTTPSourceFetch(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		switch {
		case strings.HasSuffix(r.URL.Path, "/big.json"):
			io.WriteString(w, strings.Repeat("a", 100))
		case strings.HasSuffix(r.URL.Path, "/ok.json"):
			io.WriteString(w, "{}")
		case strings.HasSuffix(r.URL.Path, "/err.json"):
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s := HTTPSource{Base: srv.URL + "/updates"}
	if b, err := s.Fetch(context.Background(), "stable/ok.json", 10); err != nil || string(b) != "{}" || path != "/updates/stable/ok.json" {
		t.Fatalf("%q %v %q", b, err, path)
	}
	_, err := s.Fetch(context.Background(), "stable/big.json", 10)
	wantCode(t, err, "metadata_invalid")
	_, err = s.Fetch(context.Background(), "stable/missing.json", 10)
	wantCode(t, err, "metadata_missing")
	_, err = s.Fetch(context.Background(), "stable/err.json", 10)
	wantCode(t, err, "source_unreachable")
	_, err = HTTPSource{Base: "not a url"}.Fetch(context.Background(), "x", 10)
	wantCode(t, err, "source_unconfigured")
}

func TestFullLengthCorruptPartGetsOneCleanDownload(t *testing.T) {
	for _, corruptSource := range []bool{false, true} {
		name := "valid source"
		if corruptSource {
			name = "corrupt source"
		}
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			blob := r.pub.release(2, "v2", true)
			dir := filepath.Join(r.cfg.Dir, "staging", "2")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, blob.sha+".part"), bytes.Repeat([]byte{0x42}, len(blob.blob)), 0o600); err != nil {
				t.Fatal(err)
			}
			r.src.flip = corruptSource
			if _, _, err := r.apply("req-full-part-0001", nil); err != nil {
				t.Fatal(err)
			}
			op := r.wait()
			if len(r.src.offsets) != 1 || r.src.offsets[0] != 0 {
				t.Fatalf("download offsets %v, want one clean download", r.src.offsets)
			}
			if corruptSource {
				if op.Error == nil || op.Error.Code != "blob_mismatch" || len(r.plat.staged) != 0 {
					t.Fatalf("corrupt source reached a slot: operation=%+v staged=%v", op, r.plat.staged)
				}
			} else if op.Error != nil || op.Phase != PhaseStaged || len(r.plat.staged) != 1 {
				t.Fatalf("clean retry did not stage: operation=%+v staged=%v", op, r.plat.staged)
			}
		})
	}
}
