// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/controllerbundle"
	"github.com/nexvirtualization/nex/internal/version"
)

type bundleLab struct {
	a         *testClient
	updateDir string
}

func newBundleLab(t *testing.T) *bundleLab {
	t.Helper()
	dir := t.TempDir()
	return &bundleLab{
		a:         newClientConfig(t, Config{Bundle: &controllerbundle.InstallConfig{Method: "bundle", Channel: "dev", Listen: ":8443"}, BundleUpdateDir: dir}),
		updateDir: dir,
	}
}

func (l *bundleLab) status(t *testing.T, s controllerbundle.Status) {
	t.Helper()
	b, _ := json.Marshal(s)
	if err := os.WriteFile(filepath.Join(l.updateDir, controllerbundle.StatusFile), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

type bundleReply struct {
	Mode      string                      `json:"mode"`
	Action    string                      `json:"action"`
	Operation *controllerbundle.Operation `json:"operation"`
	Bundle    struct {
		Version   string                      `json:"version"`
		Channel   string                      `json:"channel"`
		Available *controllerbundle.Available `json:"available"`
		CheckedAt *time.Time                  `json:"checked_at"`
		Operation *controllerbundle.Operation `json:"operation"`
	} `json:"bundle"`
}

func TestBundleControllerUpdatesReportStatusAndWriteOneRequest(t *testing.T) {
	l := newBundleLab(t)
	const route = "/api/v1/controller/updates"
	var view bundleReply
	read(t, l.a.call("GET", route, nil, nil, 200), &view)
	if view.Mode != "bundle" || view.Bundle.Version != version.Version || view.Bundle.Channel != "dev" ||
		view.Bundle.Available != nil || view.Bundle.CheckedAt != nil || view.Bundle.Operation != nil {
		t.Fatalf("a never-checked Controller reported %+v", view)
	}

	var accepted bundleReply
	submitted := time.Now().UTC()
	read(t, l.a.call("POST", route+"/apply", map[string]any{"request_id": "bundle-req-0001"}, nil, 202), &accepted)
	if accepted.Mode != "bundle" || accepted.Action != "apply" || accepted.Operation == nil || accepted.Operation.ID != "bundle-req-0001" || accepted.Operation.State != "pending" {
		t.Fatalf("unexpected acceptance %+v", accepted)
	}
	if accepted.Operation.StartedAt == nil || accepted.Operation.StartedAt.Before(submitted) || accepted.Operation.StartedAt.After(time.Now().UTC()) {
		t.Fatalf("pending operation cannot be ordered against later operations: %+v", accepted.Operation)
	}
	path := filepath.Join(l.a.c.cfg.DataDir, controllerbundle.RequestFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	request, err := controllerbundle.ParseRequest(b)
	if err != nil || request.ID != "bundle-req-0001" || request.Action != "apply" {
		t.Fatalf("request file = %q, %v", b, err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("request file mode %v", info.Mode())
	}
	read(t, l.a.call("GET", route, nil, nil, 200), &view)
	if view.Bundle.Operation == nil || view.Bundle.Operation.State != "pending" {
		t.Fatalf("the pending request is not reported: %+v", view)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if view.Bundle.Operation.StartedAt == nil || !view.Bundle.Operation.StartedAt.Equal(info.ModTime()) {
		t.Fatalf("pending report does not retain the request's server timestamp: %+v", view.Bundle.Operation)
	}

	// An exact retry replays; anything else waits for the pending request.
	read(t, l.a.call("POST", route+"/apply", map[string]any{"request_id": "bundle-req-0001"}, nil, 200), &accepted)
	if accepted.Operation.State != "pending" {
		t.Fatalf("replay = %+v", accepted)
	}
	l.a.call("POST", route+"/check", map[string]any{"request_id": "bundle-req-0001"}, nil, 409)
	l.a.call("POST", route+"/check", map[string]any{"request_id": "bundle-req-0002"}, nil, 409)
	if b2, _ := os.ReadFile(path); string(b2) != string(b) {
		t.Fatalf("a refused request replaced the pending one: %q", b2)
	}
}

func TestBundleControllerUpdateFollowsTheHelperStatus(t *testing.T) {
	l := newBundleLab(t)
	const route = "/api/v1/controller/updates"
	started := time.Now().UTC().Add(-time.Minute)
	running := &controllerbundle.Operation{ID: "bundle-run-0001", Action: "apply", State: "running", Stage: "downloading", FromVersion: "0.5.0", ToVersion: "0.6.0", StartedAt: &started}
	l.status(t, controllerbundle.Status{Available: &controllerbundle.Available{Version: "0.6.0", Sequence: 42}, CheckedAt: &started, Operation: running, UpdatedAt: time.Now().UTC()})

	var view bundleReply
	read(t, l.a.call("GET", route, nil, nil, 200), &view)
	if view.Bundle.Available == nil || view.Bundle.Available.Version != "0.6.0" || view.Bundle.Available.Sequence != 42 ||
		view.Bundle.CheckedAt == nil || view.Bundle.Operation == nil || view.Bundle.Operation.Stage != "downloading" {
		t.Fatalf("status was not reported: %+v", view)
	}
	l.a.call("POST", route+"/check", map[string]any{"request_id": "bundle-run-0002"}, nil, 409)

	// A helper that stopped reporting does not block updates for good.
	l.status(t, controllerbundle.Status{Operation: running, UpdatedAt: time.Now().UTC().Add(-2 * controllerbundle.StaleAfter)})
	read(t, l.a.call("GET", route, nil, nil, 200), &view)
	if view.Bundle.Operation.State != "failed" || view.Bundle.Operation.Error == "" {
		t.Fatalf("an abandoned operation is still running: %+v", view.Bundle.Operation)
	}
	l.a.call("POST", route+"/check", map[string]any{"request_id": "bundle-run-0002"}, nil, 202)

	// A finished operation replays on its own id and does not block a new one.
	done := time.Now().UTC()
	finished := &controllerbundle.Operation{ID: "bundle-run-0003", Action: "check", State: "succeeded", FinishedAt: &done}
	if err := os.Remove(filepath.Join(l.a.c.cfg.DataDir, controllerbundle.RequestFile)); err != nil {
		t.Fatal(err)
	}
	l.status(t, controllerbundle.Status{Operation: finished, UpdatedAt: done})
	var replay bundleReply
	read(t, l.a.call("POST", route+"/check", map[string]any{"request_id": "bundle-run-0003"}, nil, 200), &replay)
	if replay.Operation.State != "succeeded" {
		t.Fatalf("replay of a finished operation = %+v", replay)
	}
	l.a.call("POST", route+"/apply", map[string]any{"request_id": "bundle-run-0003"}, nil, 409)
	l.a.call("POST", route+"/apply", map[string]any{"request_id": "bundle-run-0004"}, nil, 202)
}

func TestBundleControllerUpdateRefusesBadRequests(t *testing.T) {
	l := newBundleLab(t)
	const route = "/api/v1/controller/updates"
	l.a.call("POST", route+"/apply", map[string]any{"request_id": "bundle-bad-0001", "host_id": "host-1"}, nil, 400)
	l.a.call("POST", route+"/rollback", map[string]any{"request_id": "bundle-bad-0001"}, nil, 400)
	l.a.call("POST", route+"/apply", map[string]any{"request_id": "short"}, nil, 400)
	l.a.call("POST", route+"/apply", map[string]any{}, nil, 400)
	csrf := l.a.csrf
	l.a.csrf = ""
	l.a.call("POST", route+"/apply", map[string]any{"request_id": "bundle-bad-0002"}, nil, 403)
	l.a.csrf = csrf
	if _, err := os.Stat(filepath.Join(l.a.c.cfg.DataDir, controllerbundle.RequestFile)); err == nil {
		t.Fatal("a refused request left a request file")
	}
}

func TestBundleControllerIgnoresAnUnreadableRequestFile(t *testing.T) {
	l := newBundleLab(t)
	path := filepath.Join(l.a.c.cfg.DataDir, controllerbundle.RequestFile)
	if err := os.WriteFile(path, []byte(`{"id":"x","action":"apply","extra":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var view bundleReply
	read(t, l.a.call("GET", "/api/v1/controller/updates", nil, nil, 200), &view)
	if view.Bundle.Operation != nil {
		t.Fatalf("a malformed request was reported: %+v", view.Bundle.Operation)
	}
	l.a.call("POST", "/api/v1/controller/updates/check", map[string]any{"request_id": "bundle-ok-0001"}, nil, 202)
}

func TestBundleControllerKeepsAgedQueuedRequestPending(t *testing.T) {
	l := newBundleLab(t)
	const route = "/api/v1/controller/updates"
	l.a.call("POST", route+"/check", map[string]any{"request_id": "bundle-aged-0001"}, nil, 202)
	path := filepath.Join(l.a.c.cfg.DataDir, controllerbundle.RequestFile)
	queued := time.Now().UTC().Add(-2 * controllerbundle.StaleAfter)
	if err := os.Chtimes(path, queued, queued); err != nil {
		t.Fatal(err)
	}
	var view bundleReply
	read(t, l.a.call("GET", route, nil, nil, 200), &view)
	if view.Bundle.Operation == nil || view.Bundle.Operation.ID != "bundle-aged-0001" || view.Bundle.Operation.State != "pending" {
		t.Fatalf("a request the helper can still execute was abandoned: %+v", view.Bundle.Operation)
	}
	l.a.call("POST", route+"/apply", map[string]any{"request_id": "bundle-aged-0002"}, nil, 409)
	var replay bundleReply
	read(t, l.a.call("POST", route+"/check", map[string]any{"request_id": "bundle-aged-0001"}, nil, 200), &replay)
	if replay.Operation == nil || replay.Operation.ID != "bundle-aged-0001" || replay.Operation.State != "pending" {
		t.Fatalf("queued request replay lost its identity: %+v", replay.Operation)
	}
}

func TestControllerVersionIsShownInReleaseForm(t *testing.T) {
	l := newBundleLab(t)
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "0.6.7~~dev.51"
	var view bundleReply
	read(t, l.a.call("GET", "/api/v1/controller/updates", nil, nil, 200), &view)
	if view.Bundle.Version != "0.6.7-dev.51" {
		t.Fatalf("the bundle view showed %q, want the release form 0.6.7-dev.51", view.Bundle.Version)
	}
	var running struct {
		Version string `json:"version"`
	}
	read(t, l.a.call("GET", "/api/v1/controller/version", nil, nil, 200), &running)
	if running.Version != "0.6.7-dev.51" {
		t.Fatalf("controller/version showed %q, want 0.6.7-dev.51", running.Version)
	}
}
