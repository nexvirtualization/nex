// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fakeStatus = `{"host_id":"h2","cluster_id":"p1","cluster_name":"Rack 2","master_host_id":"h1",
 "members":[{"host_id":"h1","hostname":"node1","status":"ready"},{"host_id":"h2","hostname":"node2","status":"ready"}],
 "promotion":{"status":"pending","stage":"fencing"}}`

type submission struct {
	path string
	body map[string]any
}

type fakeCluster struct {
	status    string
	verdict   string
	offer     clusterOffer
	submitted []submission
	op        clusterOperation
	polls     []clusterOperation // returned by successive Operation calls before op
}

func newFakeCluster() *fakeCluster {
	return &fakeCluster{
		status:  fakeStatus,
		verdict: `{"ready_to_fence":true,"fence_host_ids":["h1"],"blocking":["old-master-exclusion"]}`,
		op:      clusterOperation{OperationID: "op1", Status: "succeeded"},
	}
}

func (f *fakeCluster) Status(context.Context) (json.RawMessage, error) {
	return json.RawMessage(f.status), nil
}
func (f *fakeCluster) Preflight(context.Context) (json.RawMessage, error) {
	return json.RawMessage(f.verdict), nil
}
func (f *fakeCluster) Operation(context.Context, string) (clusterOperation, error) {
	if len(f.polls) > 0 {
		op := f.polls[0]
		f.polls = f.polls[1:]
		return op, nil
	}
	return f.op, nil
}
func (f *fakeCluster) Invite(_ context.Context, id, _ string) (clusterOffer, error) {
	return f.offer, nil
}
func (f *fakeCluster) Submit(_ context.Context, path string, body any) (clusterOperation, error) {
	b, _ := json.Marshal(body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	f.submitted = append(f.submitted, submission{path, m})
	return f.op, nil
}

func runCluster(f clusterAPI, tty bool, stdin string, args ...string) (code int, out, errOut string) {
	var o, e bytes.Buffer
	code = clusterMain(context.Background(), f, args, strings.NewReader(stdin), &o, &e, tty)
	return code, o.String(), e.String()
}

func TestClusterStatusSummaryAndJSON(t *testing.T) {
	f := newFakeCluster()
	code, out, _ := runCluster(f, false, "")
	if code != 0 || !strings.Contains(out, "node2  ready  (this host)") || !strings.Contains(out, "node1  ready  (master)") ||
		!strings.Contains(out, "Cluster:    Rack 2") || !strings.Contains(out, "Promotion: pending (fencing)") {
		t.Fatalf("summary: code=%d\n%s", code, out)
	}
	for _, args := range [][]string{{"-json"}, {"status", "-json"}} {
		_, out, _ = runCluster(f, false, "", args...)
		var v map[string]any
		if json.Unmarshal([]byte(out), &v) != nil || v["cluster_id"] != "p1" {
			t.Fatalf("%v printed %q", args, out)
		}
	}
	_, out, _ = runCluster(f, false, "", "help")
	if strings.Count(out, "\n") != 6 {
		t.Fatalf("cheat sheet: %q", out)
	}
}

func TestClusterUnknownVerbPrintsUsage(t *testing.T) {
	code, _, errOut := runCluster(newFakeCluster(), false, "", "frobnicate")
	if code != 1 || !strings.Contains(errOut, "nex cluster promote") {
		t.Fatalf("code=%d err=%q", code, errOut)
	}
}

func TestPromoteRefusedWhenNotReady(t *testing.T) {
	f := newFakeCluster()
	f.verdict = `{"ready_to_fence":false,"blocking":["a replica is missing"]}`
	code, out, errOut := runCluster(f, true, "Rack 2\n", "promote")
	if code != 1 || len(f.submitted) != 0 || !strings.Contains(out, "ready_to_fence") || !strings.Contains(errOut, "a replica is missing") {
		t.Fatalf("code=%d submitted=%v out=%q err=%q", code, f.submitted, out, errOut)
	}
	f.verdict = `{"ready_to_fence":true,"blocking":["old-master-exclusion"]}`
	if code, _, _ = runCluster(f, true, "Rack 2\n", "promote"); code != 1 || len(f.submitted) != 0 {
		t.Fatal("verdict without fence hosts submitted")
	}
}

func TestPromoteProceedsOnRealCoreVerdict(t *testing.T) {
	f := newFakeCluster()
	f.verdict = `{"ready_to_fence":true,"fence_host_ids":["h1"],"blocking":["old-master-exclusion"]}`
	code, _, errOut := runCluster(f, true, "Rack 2\n", "promote")
	if code != 0 || len(f.submitted) != 1 {
		t.Fatalf("code=%d submitted=%v err=%q", code, f.submitted, errOut)
	}
}

func TestClusterStatusRejectsExtraArguments(t *testing.T) {
	code, out, errOut := runCluster(newFakeCluster(), false, "", "status", "extra")
	if code != 1 || out != "" || !strings.Contains(errOut, "nex cluster [-json]") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestPromoteTerminalNeedsTypedClusterName(t *testing.T) {
	f := newFakeCluster()
	code, _, errOut := runCluster(f, true, "rack 2\n", "promote")
	if code != 1 || len(f.submitted) != 0 || !strings.Contains(errOut, "Type the cluster name (Rack 2) to promote node2:") || !strings.Contains(errOut, "node1") {
		t.Fatalf("wrong name: code=%d submitted=%v err=%q", code, f.submitted, errOut)
	}
	if code, _, _ = runCluster(f, true, "Rack 2", "promote"); code != 1 || len(f.submitted) != 0 {
		t.Fatal("unfinished line accepted")
	}
	code, out, errOut := runCluster(f, true, "Rack 2\n", "promote")
	if code != 0 || len(f.submitted) != 1 || !strings.Contains(out, "node2 is now the cluster master. Eject hosts you want to move with: nex cluster eject HOST") {
		t.Fatalf("code=%d submitted=%v out=%q", code, f.submitted, out)
	}
	s := f.submitted[0]
	if s.path != "/api/local/v1/cluster/promote" || s.body["confirmation"] != "Rack 2" || s.body["fence_host_ids"].([]any)[0] != "h1" || s.body["request_id"] == "" {
		t.Fatalf("body %v", s)
	}
	if !strings.Contains(errOut, "Retry: nex cluster promote -request-id ") || !strings.Contains(errOut, "-fence-host-ids=h1") {
		t.Fatalf("retry line missing: %q", errOut)
	}
}

func TestPromoteWithoutTerminalNeedsMatchingFlags(t *testing.T) {
	f := newFakeCluster()
	for _, args := range [][]string{
		{"promote"},
		{"promote", "-confirm", "Rack 2"},
		{"promote", "-confirm", "Rack 2", "-fence-host-ids", "h3"},
		{"promote", "-confirm", "Rack 2", "-fence-host-ids", "h1,h3"},
		{"promote", "-confirm", "wrong", "-fence-host-ids", "h1"},
	} {
		if code, _, _ := runCluster(f, false, "", args...); code != 1 || len(f.submitted) != 0 {
			t.Fatalf("%v: code=%d submitted=%v", args, code, f.submitted)
		}
	}
	if code, _, errOut := runCluster(f, false, "", "promote", "-confirm", "Rack 2", "-fence-host-ids", "h1,h1"); code != 0 || len(f.submitted) != 1 {
		t.Fatalf("code=%d err=%q", code, errOut)
	}
}

func TestEjectResolvesHostnameAndNeedsTypedHostname(t *testing.T) {
	f := newFakeCluster()
	if code, _, _ := runCluster(f, true, "h1\n", "eject", "node1"); code != 1 || len(f.submitted) != 0 {
		t.Fatal("host id typed instead of hostname was accepted")
	}
	if code, _, _ := runCluster(f, false, "", "eject", "node1"); code != 1 || len(f.submitted) != 0 {
		t.Fatal("eject without terminal or -confirm")
	}
	if code, _, _ := runCluster(f, false, "", "eject", "nobody", "-confirm", "nobody"); code != 1 || len(f.submitted) != 0 {
		t.Fatal("unknown member accepted")
	}
	code, out, _ := runCluster(f, true, "node1\n", "eject", "node1")
	if code != 0 || len(f.submitted) != 1 || f.submitted[0].path != "/api/local/v1/cluster/members/h1/eject" || f.submitted[0].body["confirmation"] != "node1" ||
		!strings.Contains(out, "node1 was removed from the cluster.") {
		t.Fatalf("code=%d submitted=%v out=%q", code, f.submitted, out)
	}
	if code, _, _ := runCluster(f, false, "", "eject", "h1", "-confirm", "node1"); code != 0 || f.submitted[1].path != "/api/local/v1/cluster/members/h1/eject" {
		t.Fatal("host ID with -confirm failed")
	}
}

func TestMasterNeedsClusterName(t *testing.T) {
	f := newFakeCluster()
	if code, _, _ := runCluster(f, true, "node1\n", "master", "node1"); code != 1 || len(f.submitted) != 0 {
		t.Fatal("wrong confirmation accepted")
	}
	code, out, _ := runCluster(f, true, "Rack 2\n", "master", "node1")
	b := f.submitted[0].body
	if code != 0 || b["host_id"] != "h1" || b["confirmation"] != "Rack 2" || !strings.Contains(out, "node1 is now the cluster master.") {
		t.Fatalf("code=%d body=%v out=%q", code, b, out)
	}
}

func TestNeedsAttentionKeepsPollingUntilSucceeded(t *testing.T) {
	f := newFakeCluster()
	f.op = clusterOperation{OperationID: "op1", Status: "needs_attention", Error: "settling"}
	f.polls = []clusterOperation{{OperationID: "op1", Status: "succeeded"}}
	code, out, errOut := runCluster(f, false, "", "master", "node1", "-confirm", "Rack 2")
	if code != 0 || !strings.Contains(out, "node1 is now the cluster master.") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestNeedsAttentionAtTimeoutIsNotFailure(t *testing.T) {
	f := newFakeCluster()
	f.op = clusterOperation{OperationID: "op1", Status: "needs_attention", Error: "settling"}
	code, out, errOut := runCluster(f, false, "", "master", "node1", "-confirm", "Rack 2", "-wait", "1ms")
	if code != 1 || strings.Contains(out, "is now") || !strings.Contains(errOut, "not failed: still finishing on Nex Core") || !strings.Contains(errOut, "settling") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestOperationFailureExitsNonZero(t *testing.T) {
	f := newFakeCluster()
	f.op = clusterOperation{OperationID: "op1", Status: "failed", Error: "the master refused"}
	code, out, errOut := runCluster(f, false, "", "master", "node1", "-confirm", "Rack 2")
	if code != 1 || !strings.Contains(errOut, "failed: the master refused") || strings.Contains(out, "is now") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestClusterAddOfferRoundTripsThroughJoin(t *testing.T) {
	master := newFakeCluster()
	master.offer = clusterOffer{MasterURL: "https://master.example:8443", ClusterCAPEM: "PEM", Invitation: "secret-invitation", ExpiresAt: time.Now().Add(10 * time.Minute)}
	code, out, errOut := runCluster(master, false, "", "add", "h3")
	if code != 0 || strings.Count(out, "\n") != 1 || !strings.HasPrefix(out, "nex-offer:") ||
		!strings.Contains(errOut, "Run nex cluster join on the joining host within 10 minutes") || strings.Contains(errOut, "secret-invitation") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
	}
	line := strings.TrimSpace(out)
	token := line[strings.Index(line, "nex-offer:"):]

	for name, call := range map[string]func(*fakeCluster) (int, string, string){
		"argument": func(f *fakeCluster) (int, string, string) { return runCluster(f, false, "", "join", token) },
		"stdin":    func(f *fakeCluster) (int, string, string) { return runCluster(f, false, out, "join", "-") },
		"no arg":   func(f *fakeCluster) (int, string, string) { return runCluster(f, false, token+"\n", "join") },
		"prompt":   func(f *fakeCluster) (int, string, string) { return runCluster(f, true, token+"\n", "join") },
	} {
		t.Run(name, func(t *testing.T) {
			joiner := newFakeCluster()
			code, out, errOut := call(joiner)
			if code != 0 || len(joiner.submitted) != 1 || !strings.Contains(out, "This host joined the cluster") {
				t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
			}
			b := joiner.submitted[0].body
			if joiner.submitted[0].path != "/api/local/v1/cluster/join-invitation" || b["master_url"] != "https://master.example:8443" ||
				b["cluster_ca_pem"] != "PEM" || b["invitation"] != "secret-invitation" || b["request_id"] == "" {
				t.Fatalf("body %v", b)
			}
			if strings.Contains(errOut, "secret-invitation") || strings.Contains(errOut, "nex-offer:") {
				t.Fatalf("offer leaked to stderr: %q", errOut)
			}
		})
	}
	if code, _, _ := runCluster(newFakeCluster(), false, "", "join", "nex-offer:garbage"); code != 1 {
		t.Fatal("invalid offer accepted")
	}
}

func TestClusterRetryLineParsesBackToSameArguments(t *testing.T) {
	f := newFakeCluster()
	_, _, errOut := runCluster(f, true, "node1\n", "eject", "node1", "-wait", "90s")
	retry := strings.TrimSpace(strings.SplitN(strings.SplitN(errOut, "Retry: nex ", 2)[1], "\n", 2)[0])
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh:", err)
	}
	parsed, err := exec.Command(sh, "-c", "set -- "+retry+"; printf '%s\\000' \"$@\"").Output()
	if err != nil {
		t.Fatalf("sh failed parsing retry line %q: %v", retry, err)
	}
	args := strings.Split(strings.TrimSuffix(string(parsed), "\x00"), "\x00")
	if args[0] != "cluster" || args[1] != "eject" || args[2] != "node1" {
		t.Fatalf("retry args %q", args)
	}
	id := f.submitted[0].body["request_id"]
	if code, _, _ := runCluster(f, false, "", args[1:]...); code != 0 || len(f.submitted) != 2 ||
		f.submitted[1].body["request_id"] != id || f.submitted[1].body["confirmation"] != "node1" {
		t.Fatalf("retry did not repeat the request: %v", f.submitted)
	}
}

func TestClusterClientOverUnixSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "nexcluster")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "c.sock")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/local/v1/cluster", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(fakeStatus)) })
	mux.HandleFunc("POST /api/local/v1/cluster/master", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["host_id"] == "h9" {
			w.WriteHeader(http.StatusConflict)
			w.Write([]byte(`{"error":"only the master can do this"}`))
			return
		}
		w.WriteHeader(http.StatusAccepted)
		w.Write([]byte(`{"operation_id":"` + body["request_id"] + `","status":"pending"}`))
	})
	mux.HandleFunc("GET /api/local/v1/cluster/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"operation_id":"` + r.PathValue("id") + `","kind":"cluster-transfer","status":"succeeded"}`))
	})
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Skip("no unix sockets:", err)
	}
	srv := httptest.NewUnstartedServer(mux)
	srv.Listener = l
	srv.Start()
	defer srv.Close()

	t.Setenv("NEX_CORE_SOCKET", socket)
	api := newClusterClient()
	var o, e bytes.Buffer
	code := clusterMain(context.Background(), api, []string{"master", "node1", "-confirm", "Rack 2", "-request-id", "req-00000001", "-wait", "5s"},
		strings.NewReader(""), &o, &e, false)
	if code != 0 || !strings.Contains(o.String(), "node1 is now the cluster master.") {
		t.Fatalf("code=%d out=%q err=%q", code, o.String(), e.String())
	}
	if _, err := api.Submit(context.Background(), "/api/local/v1/cluster/master", map[string]string{"host_id": "h9"}); err == nil || err.Error() != "only the master can do this" {
		t.Fatalf("error body not surfaced: %v", err)
	}
}
