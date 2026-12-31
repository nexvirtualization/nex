// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func clusterTestStore(t *testing.T, dir, host, cluster string) *agent.Store {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := agent.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.State.HostID, s.State.ClusterID = host, cluster
	if err = s.Save(); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestJoinClusterAcceptsRealOneUseOffer(t *testing.T) {
	s, cfg := testService(t)
	member := clusterTestStore(t, cfg.AgentStateDir, "member-1", "member-default")
	csr, err := agent.ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	if err = member.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Join(cfg.AgentStateDir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	master := clusterTestStore(t, t.TempDir(), "master-1", "cluster-1")
	defer master.Close()
	// The peer TLS configuration needs the master CA created before the listener starts.
	if _, _, err = agent.CreateClusterJoinOffer(master, "https://master.example.test", "member-1", csr); err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := agent.ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(agent.ClusterPeerHandler(master))
	server.TLS = tlsConfig
	server.StartTLS()
	defer server.Close()
	ca, offer, err := agent.CreateClusterJoinOffer(master, server.URL, "member-1", csr)
	if err != nil {
		t.Fatal(err)
	}
	if len(offer) <= 256 {
		t.Fatalf("test offer unexpectedly small: %d bytes", len(offer))
	}
	cookie, csrf := loginLocal(t, s)
	w := callLocal(s, "POST", "/api/local/v1/cluster/join", map[string]string{"master_url": server.URL, "cluster_ca_pem": ca, "offer": offer}, cookie, csrf, "https://core.test")
	if w.Code != 200 {
		t.Fatalf("join rejected real offer (%d bytes): %d %s", len(offer), w.Code, w.Body)
	}
	handoffAgents.Lock()
	joined, err := getHandoffAgent(cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if joined.store.State.ClusterID != "cluster-1" || joined.store.State.HostID != "member-1" {
		t.Fatalf("joined state = %#v", joined.store.State)
	}
}

// The host-local cluster view is what a recovery procedure reads when no Controller answers.
func TestLocalClusterViewRequiresSessionAndReportsMembership(t *testing.T) {
	s, cfg := testService(t)
	member := clusterTestStore(t, cfg.AgentStateDir, "member-1", "member-cluster")
	if err := agent.EnsureClusterMembership(member); err != nil {
		t.Fatal(err)
	}
	if err := member.Close(); err != nil {
		t.Fatal(err)
	}
	if w := callLocal(s, "GET", "/api/local/v1/cluster", nil, "", "", "https://core.test"); w.Code != 401 {
		t.Fatalf("unauthenticated cluster view = %d %s", w.Code, w.Body)
	}
	cookie, csrf := loginLocal(t, s)
	w := callLocal(s, "GET", "/api/local/v1/cluster", nil, cookie, csrf, "https://core.test")
	if w.Code != 200 {
		t.Fatalf("cluster view = %d %s", w.Code, w.Body)
	}
	var view struct {
		ClusterID    string                      `json:"cluster_id"`
		ClusterName  string                      `json:"cluster_name"`
		Role         string                      `json:"role"`
		MasterHostID string                      `json:"master_host_id"`
		Members      []protocol.ClusterMember    `json:"members"`
		Join         *protocol.ClusterJoinStatus `json:"join"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.ClusterID != "member-cluster" || view.Role != "master" || view.MasterHostID != "member-1" || len(view.Members) != 1 || view.Members[0].HostID != "member-1" {
		t.Fatalf("cluster view = %+v", view)
	}
	if view.Join != nil {
		t.Fatalf("unstarted join reported: %+v", view.Join)
	}
}

// The host-local cluster view carries this Core's own restriction, so an operator at the host
// console can read why nothing starts when no Controller answers. The reason and conflicts
// themselves come from the same agent.ClusterRestrictedReport the Controller inventory reports,
// which the agent tests cover against a genuinely restricted host.
func TestLocalClusterViewCarriesTheRestriction(t *testing.T) {
	s, cfg := testService(t)
	member := clusterTestStore(t, cfg.AgentStateDir, "member-1", "member-cluster")
	if err := agent.EnsureClusterMembership(member); err != nil {
		t.Fatal(err)
	}
	if status := agent.ClusterRestrictedReport(member); status != nil {
		t.Fatalf("the master of a single-host cluster reported a restriction: %#v", status)
	}
	if err := member.Close(); err != nil {
		t.Fatal(err)
	}
	cookie, csrf := loginLocal(t, s)
	w := callLocal(s, "GET", "/api/local/v1/cluster", nil, cookie, csrf, "https://core.test")
	if w.Code != 200 {
		t.Fatalf("cluster view = %d %s", w.Code, w.Body)
	}
	var view map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	raw, ok := view["restricted"]
	if !ok {
		t.Fatalf("the host-local cluster view does not report the restriction: %s", w.Body)
	}
	var restricted *protocol.ClusterRestrictedStatus
	if err := json.Unmarshal(raw, &restricted); err != nil {
		t.Fatal(err)
	}
	if restricted != nil {
		t.Fatalf("an unrestricted host reported %#v", restricted)
	}
}
