// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/controller"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// Each listener owns a new Controller database, CA and operator session.
func TestMapControllerAdoption(t *testing.T) {
	s := testStore(t)
	history := newUsageHistory(t.TempDir(), "host")
	now := time.Now().UTC()
	history.record("host", now, []historyPoint{point("cpu.total", 12), point("memory.used", 345)})
	monitor := NewMonitor(time.Second, nil)
	cfg := RunConfig{ProbeTimeout: time.Second, ProbeInterval: time.Second, history: history}
	var host, cluster, appID string
	for _, name := range []string{"original", "replacement"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			c, err := controller.Open(controller.Config{DataDir: filepath.Join(t.TempDir(), "controller"), Username: "operator", Password: "a-long-test-password"})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			handler := c.Handler()
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/agent/report" {
					raw, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
						return
					}
					var req struct {
						Inventory json.RawMessage
					}
					if err = json.Unmarshal(raw, &req); err != nil {
						t.Error("invalid report", err)
					}
					var inv protocol.Inventory
					if err = json.Unmarshal(req.Inventory, &inv); err != nil || !reflect.DeepEqual(inv.CurrentUsage, history.currentUsage) {
						t.Errorf("report usage = %+v (%v)", inv.CurrentUsage, err)
					}

					r.Body = io.NopCloser(bytes.NewReader(raw))
				}
				handler.ServeHTTP(w, r)
			}))
			srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
			srv.StartTLS()
			defer srv.Close()
			var cookie *http.Cookie
			var csrf string
			call := func(method, path, body string, want int) *httptest.ResponseRecorder {
				t.Helper()
				r := httptest.NewRequest(method, "https://controller.example"+path, bytes.NewBufferString(body)).WithContext(ctx)
				r.Header.Set("Content-Type", "application/json")
				if cookie != nil {
					r.AddCookie(cookie)
					r.Header.Set("X-CSRF-Token", csrf)
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, r)
				if rec.Code != want {
					t.Errorf("%s: %d %s", path, rec.Code, rec.Body.String())
				}
				return rec
			}
			decode := func(rec *httptest.ResponseRecorder, out any) {
				t.Helper()
				if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
					t.Fatal(err)
				}
			}
			login := call("POST", "/api/v1/session", `{"username":"operator","password":"a-long-test-password"}`, 200)
			var session map[string]string
			decode(login, &session)
			if cookies := login.Result().Cookies(); len(cookies) == 1 {
				cookie = cookies[0]
			} else {
				t.Fatal("missing operator session")
			}
			csrf = session["csrf_token"]
			var site protocol.Site
			decode(call("POST", "/api/v1/sites", `{"name":"Lab"}`, 201), &site)
			var grant struct{ Token string }
			decode(call("POST", "/api/v1/enrollment-tokens", `{"site_id":"`+site.ID+`"}`, 201), &grant)
			if name == "replacement" {
				if err := report(ctx, s, monitor, cfg); err == nil {
					t.Fatal("Core reached the closed original Controller")
				}
			}
			trust := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
			if err := Enroll(ctx, s, srv.URL, trust, grant.Token, "", ""); err != nil {
				t.Fatal(err)
			}
			if host == "" {
				host, cluster = s.State.HostID, s.State.ClusterID
			} else if host != s.State.HostID || cluster != s.State.ClusterID {
				t.Fatal("replacement changed identity")
			}
			if err := EnsureClusterMembership(s); err != nil {
				t.Fatal(err)
			}
			if name == "original" {
				settings := appsSettings("Notes")
				settings.HostIDs = []string{host}
				install := appsCommand("install-notes", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings})
				install.Apps.ClusterID = cluster
				if result := ExecuteApps(ctx, s, install); result.Status != "succeeded" {
					t.Fatal(result)
				}
				appID = appsRecord(t, s).Applications[0].ID
				if err := saveClusterBackupRun(s, protocol.BackupRun{ClusterID: cluster, OperationID: "backup-one", VMID: "guest-one", Kind: protocol.BackupKindBackupNow, Status: "failed", Stage: "done", RepositoryID: "repo-one", CreatedAt: now, UpdatedAt: now}); err != nil {
					t.Fatal(err)
				}
			}
			send := func() {
				t.Helper()
				if err := report(ctx, s, monitor, cfg); err != nil {
					t.Fatal(err)
				}
			}
			send()
			send()
			var hosts []protocol.Host
			decode(call("GET", "/api/v1/hosts", "", 200), &hosts)
			if len(hosts) != 1 || hosts[0].ID != host || hosts[0].ClusterID != cluster || hosts[0].Inventory == nil || !reflect.DeepEqual(hosts[0].Inventory.CurrentUsage, history.currentUsage) {
				t.Errorf("host list failed to project the adopted host sample")
			}
			if name == "original" {
				return
			}
			// Reconnect using only the credential and identities in the Core store.
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			credential := s.State.CertificatePEM
			s, err = OpenStore(s.dir)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if s.State.HostID != host || s.State.ClusterID != cluster || s.State.CertificatePEM != credential {
				t.Fatal("persisted identity changed")
			}
			send()
			path := "/api/v1/clusters/" + cluster
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- call("GET", path+"/apps/usage", "", 200) }()
			var usage protocol.ApplicationUsageSummary
			for usage.ClusterID == "" {
				select {
				case response := <-done:
					decode(response, &usage)
					if _, found := usage.Applications[appID]; usage.ClusterID != cluster || !found {
						t.Fatal(usage)
					}
				case <-time.After(100 * time.Millisecond):
					send()
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			var protection protocol.ProtectionSummary
			decode(call("GET", path+"/protection-summary", "", 200), &protection)
			if protection.ClusterID != cluster || protection.VMs["guest-one"].Result != "failed" {
				t.Fatal(protection)
			}
		})
		if t.Failed() {
			return
		}
	}
}
