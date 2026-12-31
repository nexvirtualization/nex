// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// appsTestHost marks a peer request with the member serving it, so one Docker fake can tell the
// hosts of this process apart.
type appsTestHost struct{}

func serveAppsPeer(t *testing.T, master, member *Store, wrap func(http.Handler) http.Handler) {
	t.Helper()
	config, err := ClusterPeerTLSConfig(member)
	if err != nil {
		t.Fatal(err)
	}
	inner := ClusterPeerHandler(member)
	var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), appsTestHost{}, member.State.HostID)))
	})
	if wrap != nil {
		handler = wrap(handler)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	setMemberPeerOrigin(t, master, member.State.HostID, server.URL)
	t.Cleanup(func() { ClearClusterReplicaStateForTest(master); ClearClusterReplicaStateForTest(member) })
}

// appsVolumeHosts gives each member's volumes the folder dirs names for it.
func appsVolumeHosts(t *testing.T, dirs map[string]string) {
	t.Helper()
	restore := vmhost.Docker
	vmhost.Docker = func(ctx context.Context, _ []byte, args ...string) ([]byte, error) {
		host, _ := ctx.Value(appsTestHost{}).(string)
		if dir, ok := dirs[host]; ok && args[0] == "volume" {
			switch args[1] {
			case "create":
				return []byte(args[len(args)-1]), nil
			case "inspect":
				return []byte("local " + dir), nil
			}
		}
		return nil, errors.New("unexpected docker " + strings.Join(args, " "))
	}
	t.Cleanup(func() { vmhost.Docker = restore })
}

func appsVolumeFolder(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "_data")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The master relays a delta copy between two members, counts the file bytes it carries and those the
// new host keeps, and accepts the copy only when both hosts sum the same folder.
func TestAppsCopyVolumeDeltaRelaysAndChecksTree(t *testing.T) {
	ctx := context.Background()
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	old, next := peerStore(t, "member-1", "solo-1"), peerStore(t, "member-2", "solo-2")
	joinPeerMember(t, master, old)
	joinPeerMember(t, master, next)
	var tamper atomic.Bool
	var written []protocol.AppVolumeCopy
	serveAppsPeer(t, master, old, nil)
	serveAppsPeer(t, master, next, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != clusterAppsPath+"volume/delta-write" {
				h.ServeHTTP(w, r)
				return
			}
			answer := httptest.NewRecorder()
			h.ServeHTTP(answer, r)
			var got protocol.AppVolumeCopy
			if answer.Code != http.StatusOK || json.Unmarshal(answer.Body.Bytes(), &got) != nil {
				http.Error(w, answer.Body.String(), answer.Code)
				return
			}
			written = append(written, got)
			if tamper.Load() {
				got.Tree = strings.Repeat("0", 64)
			}
			_ = json.NewEncoder(w).Encode(got)
		})
	})
	src, dst := appsVolumeFolder(t), appsVolumeFolder(t)
	if err := os.WriteFile(filepath.Join(src, "notes.txt"), []byte("kept"), 0600); err != nil {
		t.Fatal(err)
	}
	appsVolumeHosts(t, map[string]string{"member-1": src, "member-2": dst})
	const volume = "nex-111111111111-config"
	var done atomic.Int64
	if err := appsCopyVolumeDelta(ctx, master, "member-1", "member-2", volume, protocol.AppVolumeCompareContent, nil, false, &done); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "notes.txt")); err != nil || string(b) != "kept" {
		t.Fatalf("copied %q %v", b, err)
	}
	if done.Load() != 4 {
		t.Fatalf("counted %d bytes, want 4", done.Load())
	}
	// A second catch-up keeps the file: it counts in full, though its contents stay behind.
	list, err := appsListVolume(ctx, master, "member-2", volume, true)
	if err != nil || !slices.ContainsFunc(list, func(e protocol.AppVolumeEntry) bool { return e.Path == "notes.txt" && e.SHA256 != "" }) {
		t.Fatalf("listed %+v %v", list, err)
	}
	done.Store(0)
	if err := appsCopyVolumeDelta(ctx, master, "member-1", "member-2", volume, protocol.AppVolumeCompareContent, list, false, &done); err != nil {
		t.Fatal(err)
	}
	if done.Load() != 4 || len(written) != 2 || written[1].Bytes >= written[0].Bytes {
		t.Fatalf("counted %d bytes of streams %+v", done.Load(), written)
	}
	// A new host that holds something else fails the copy. Keeping a file changes it, so it lists again.
	if list, err = appsListVolume(ctx, master, "member-2", volume, true); err != nil {
		t.Fatal(err)
	}
	tamper.Store(true)
	err = appsCopyVolumeDelta(ctx, master, "member-1", "member-2", volume, protocol.AppVolumeCompareContent, list, false, &done)
	if err == nil || !strings.Contains(err.Error(), "the copy on host member-2 does not match host member-1") {
		t.Fatalf("accepted a different folder: %v", err)
	}
}

// slowHash takes its time over each piece of a file it hashes.
type slowHash struct{ hash.Hash }

func (h slowHash) Write(p []byte) (int, error) {
	time.Sleep(50 * time.Millisecond)
	return h.Hash.Write(p)
}

// A file whose hash outlasts the stall still copies, because the old host says it is still there
// while it hashes; an old host that is really silent still stalls the copy.
func TestAppsCopyVolumeDeltaOutlastsALongHash(t *testing.T) {
	ctx := context.Background()
	restoreStall, restoreWait, restoreHash := appsVolumeStall, vmhost.AppVolumeWait, vmhost.AppVolumeHash
	// The fakes are registered first, so they are restored after the servers finish their requests.
	t.Cleanup(func() {
		appsVolumeStall, vmhost.AppVolumeWait, vmhost.AppVolumeHash = restoreStall, restoreWait, restoreHash
	})
	appsVolumeStall, vmhost.AppVolumeWait = 400*time.Millisecond, 10*time.Millisecond
	vmhost.AppVolumeHash = func() hash.Hash { return slowHash{sha256.New()} }
	src, dst := appsVolumeFolder(t), appsVolumeFolder(t)
	appsVolumeHosts(t, map[string]string{"member-1": src, "member-2": dst})
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	old, next := peerStore(t, "member-1", "solo-1"), peerStore(t, "member-2", "solo-2")
	joinPeerMember(t, master, old)
	joinPeerMember(t, master, next)
	serveAppsPeer(t, master, old, nil)
	// Both hosts share this process's volume locks, and the new host now writes while the old one
	// still reads, so it writes under another name.
	serveAppsPeer(t, master, next, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.URL.RawQuery = "name=nex-222222222222-config"
			h.ServeHTTP(w, r)
		})
	})
	// 60 pieces of 32 KiB hash in 3 s: longer than the stall, and than the first read's allowance.
	data := bytes.Repeat([]byte("nex"), 10<<16)
	if err := os.WriteFile(filepath.Join(src, "disk.img"), data, 0600); err != nil {
		t.Fatal(err)
	}
	const volume = "nex-111111111111-config"
	var done atomic.Int64
	if err := appsCopyVolumeDelta(ctx, master, "member-1", "member-2", volume, protocol.AppVolumeCompareContent, nil, false, &done); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "disk.img")); err != nil || !bytes.Equal(b, data) || done.Load() != int64(len(data)) {
		t.Fatalf("copied %d bytes, counted %d: %v", len(b), done.Load(), err)
	}
	vmhost.AppVolumeWait = time.Hour
	if err := appsCopyVolumeDelta(ctx, master, "member-1", "member-2", volume, protocol.AppVolumeCompareContent, nil, false, &done); err == nil {
		t.Fatal("a host that sent nothing for longer than the stall kept the copy going")
	}
}

// Many kept files, each hashed within the wait but together longer than the stall, still copy: the
// old host's keep-alive clock runs across files, not from each one. The stall is four waits, as in
// production.
func TestAppsCopyVolumeDeltaOutlastsManyShortHashes(t *testing.T) {
	ctx := context.Background()
	restoreStall, restoreWait, restoreHash := appsVolumeStall, vmhost.AppVolumeWait, vmhost.AppVolumeHash
	t.Cleanup(func() {
		appsVolumeStall, vmhost.AppVolumeWait, vmhost.AppVolumeHash = restoreStall, restoreWait, restoreHash
	})
	src, dst := appsVolumeFolder(t), appsVolumeFolder(t)
	appsVolumeHosts(t, map[string]string{"member-1": src, "member-2": dst})
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	old, next := peerStore(t, "member-1", "solo-1"), peerStore(t, "member-2", "solo-2")
	joinPeerMember(t, master, old)
	joinPeerMember(t, master, next)
	serveAppsPeer(t, master, old, nil)
	serveAppsPeer(t, master, next, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.URL.RawQuery = "name=nex-222222222222-config"
			h.ServeHTTP(w, r)
		})
	})
	// Each file is three pieces of 32 KiB, which the slow hash takes 150 ms over: 24 of them take
	// 3.6 s, against a stall of 800 ms.
	data := bytes.Repeat([]byte("nex"), 32<<10)
	for i := range 24 {
		if err := os.WriteFile(filepath.Join(src, fmt.Sprintf("part-%02d.bin", i)), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	const volume = "nex-111111111111-config"
	var done atomic.Int64
	if err := appsCopyVolumeDelta(ctx, master, "member-1", "member-2", volume, protocol.AppVolumeCompareContent, nil, false, &done); err != nil {
		t.Fatal(err)
	}
	list, err := vmhost.ListAppVolume(context.WithValue(ctx, appsTestHost{}, "member-2"), "nex-222222222222-config", true)
	if err != nil {
		t.Fatal(err)
	}
	appsVolumeStall, vmhost.AppVolumeWait = 800*time.Millisecond, 200*time.Millisecond
	vmhost.AppVolumeHash = func() hash.Hash { return slowHash{sha256.New()} }
	if err = appsCopyVolumeDelta(ctx, master, "member-1", "member-2", volume, protocol.AppVolumeCompareContent, list, false, &done); err != nil {
		t.Fatalf("a catch-up that keeps every file stalled: %v", err)
	}
}

func TestAppsListVolumeRefusesOverLimit(t *testing.T) {
	ctx := context.Background()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	var oversize atomic.Bool
	serveAppsPeer(t, master, member, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if oversize.Load() && r.URL.Path == clusterAppsPath+"volume/list" {
				_, _ = w.Write([]byte(`{"entries":[` + strings.Repeat(" ", int(vmhost.AppVolumeListLimit+64<<10)) + `]}`))
				return
			}
			h.ServeHTTP(w, r)
		})
	})
	dir := appsVolumeFolder(t)
	for i := range 20 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("file-%02d.txt", i)), []byte("data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	appsVolumeHosts(t, map[string]string{"member-1": dir})
	const volume = "nex-111111111111-config"
	if list, err := appsListVolume(ctx, master, "member-1", volume, false); err != nil || len(list) != 21 {
		t.Fatalf("listed %d entries: %v", len(list), err)
	}
	restore := vmhost.AppVolumeListLimit
	vmhost.AppVolumeListLimit = 1 << 10
	t.Cleanup(func() { vmhost.AppVolumeListLimit = restore })
	// The member refuses to list more than the cap.
	if _, err := appsListVolume(ctx, master, "member-1", volume, false); !errors.Is(err, vmhost.ErrAppVolumeTooManyFiles) {
		t.Fatalf("listed a folder over the cap: %v", err)
	}
	// The master refuses an answer over it.
	oversize.Store(true)
	if _, err := appsListVolume(ctx, master, "member-1", volume, false); !errors.Is(err, vmhost.ErrAppVolumeTooManyFiles) {
		t.Fatalf("read a list over the cap: %v", err)
	}
}

func TestAppsPeerDeltaPathsNeedMaster(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	handler := ClusterAppsHandler(member)
	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "volume/list"},
		{http.MethodPost, "volume/delta-read"},
		{http.MethodPut, "volume/delta-write?name=nex-111111111111-config"},
		{http.MethodPost, "pull"},
	} {
		answer := httptest.NewRecorder()
		handler.ServeHTTP(answer, httptest.NewRequest(route.method, clusterAppsPath+route.path, strings.NewReader("{}")))
		if answer.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s answered %d to a caller that is not the master", route.method, route.path, answer.Code)
		}
	}
	// The master reaches the new paths; a path the member does not serve is still unknown.
	if err := appsPullImages(context.Background(), master, "member-1", nil); err != nil {
		t.Fatal(err)
	}
	_, err := appsPeerSend(master, "member-1", func(origin string) (*http.Request, error) {
		return http.NewRequest(http.MethodPost, origin+clusterAppsPath+"volume/unknown", strings.NewReader("{}"))
	})
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("an unknown path answered %v", err)
	}
}

// A delta read that fails before it sends anything is refused, so a busy volume is retried rather
// than taken for an empty folder.
func TestAppsDeltaReadRefusesBeforeSending(t *testing.T) {
	ctx := context.Background()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveAppsPeer(t, master, member, nil)
	appsVolumeHosts(t, map[string]string{"member-1": appsVolumeFolder(t)})
	inspected := make(chan struct{}, 1)
	docker := vmhost.Docker
	vmhost.Docker = func(ctx context.Context, in []byte, args ...string) ([]byte, error) {
		if args[0] == "volume" && args[1] == "inspect" {
			select {
			case inspected <- struct{}{}:
			default:
			}
		}
		return docker(ctx, in, args...)
	}
	const volume = "nex-111111111111-config"
	// A write in progress holds the volume.
	r, w := io.Pipe()
	defer r.Close()
	finished := make(chan error, 1)
	go func() {
		_, err := vmhost.WriteAppVolume(context.WithValue(ctx, appsTestHost{}, "member-1"), volume, r)
		finished <- err
	}()
	<-inspected
	delta := &protocol.AppVolumeDeltaRequest{Volume: volume, Compare: protocol.AppVolumeCompareContent}
	if body, _, err := appsVolumeSource(ctx, master, "member-1", volume, delta); !errors.Is(err, vmhost.ErrAppVolumeBusy) {
		if body != nil {
			body.Close()
		}
		t.Fatalf("a busy volume answered %v", err)
	}
	_ = w.CloseWithError(context.Canceled)
	<-finished
	delta.Compare = "bogus"
	if body, _, err := appsVolumeSource(ctx, master, "member-1", volume, delta); err == nil || !strings.Contains(err.Error(), "HTTP 409") || !strings.Contains(err.Error(), "unknown comparison") {
		if body != nil {
			body.Close()
		}
		t.Fatalf("an unknown comparison answered %v", err)
	}
}

func TestAppsMovePrecopyReadyNeedsEveryMember(t *testing.T) {
	ctx := context.Background()
	s := peerStore(t, "master-1", "cluster-1")
	membership := protocol.ClusterMembership{MasterHostID: "master-1", Members: []protocol.ClusterMember{
		{HostID: "master-1", Status: "ready"}, {HostID: "member-1", Status: "ready"},
		{HostID: "member-2", Status: "ready"}, {HostID: "member-3", Status: "ejected"},
	}}
	answers := map[string]bool{"member-1": true, "member-2": true}
	var mu sync.Mutex
	origStatus := appsNetworkPolicyStatus
	t.Cleanup(func() { appsNetworkPolicyStatus = origStatus })
	appsNetworkPolicyStatus = func(_ context.Context, _ *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		mu.Lock()
		defer mu.Unlock()
		if m.HostID == "master-1" {
			t.Error("asked the master about itself")
		}
		if !answers[m.HostID] {
			return protocol.ClusterUpdateHostStatus{}, errors.New("connection refused")
		}
		return protocol.ClusterUpdateHostStatus{HostID: m.HostID}, nil
	}
	if !appsMovePrecopyReady(ctx, s, membership) {
		t.Fatal("not ready though every member answers")
	}
	mu.Lock()
	answers["member-2"] = false
	mu.Unlock()
	if appsMovePrecopyReady(ctx, s, membership) {
		t.Fatal("ready though member-2 does not answer")
	}
	if !appsMovePrecopyReady(ctx, s, membership, "master-1", "member-1") {
		t.Fatal("a move between hosts that both answer is not ready")
	}
	if appsMovePrecopyReady(ctx, s, membership, "member-1", "member-9") {
		t.Fatal("ready for a host outside the cluster")
	}
	appsNetworkPolicyStatus = func(context.Context, *Store, protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		return protocol.ClusterUpdateHostStatus{}, errors.New("connection refused")
	}
	if appsMovePrecopyReady(ctx, s, membership, "member-1") {
		t.Fatal("ready though member-1 did not answer")
	}
}

// The new host pulls the images it is asked for, but never one from a registry that needs a
// sign-in, and a failed pull reaches the master as the member's answer.
func TestAppsPullImagesAsksTheNewHost(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	signIn := registryCommand("reg-1", protocol.AppsRegistryKind, appsRecord(t, master).Generation, protocol.AppRegistry{Server: "registry.example.com:5000", Username: "builder", Password: registrySecret})
	if r := ExecuteApps(context.Background(), master, signIn); r.Status != "succeeded" {
		t.Fatal(r)
	}
	var mu sync.Mutex
	var pulled []string
	restore := vmhost.Docker
	vmhost.Docker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		image := args[len(args)-1]
		if args[0] != "pull" || strings.HasPrefix(image, "example/broken") {
			return nil, errors.New("no such image")
		}
		pulled = append(pulled, image)
		return nil, nil
	}
	t.Cleanup(func() { vmhost.Docker = restore })
	digest := "@sha256:" + strings.Repeat("a", 64)
	if err := appsPullImages(context.Background(), master, "member-1", []string{"registry.example.com:5000/private/web" + digest, "example/web" + digest}); err != nil || !slices.Equal(pulled, []string{"example/web" + digest}) {
		t.Fatalf("pulled %v: %v", pulled, err)
	}
	err := appsPullImages(context.Background(), master, "member-1", []string{"example/broken" + digest, "--help"})
	if err == nil || !strings.Contains(err.Error(), "HTTP 502") || !strings.Contains(err.Error(), "no such image") || !strings.Contains(err.Error(), "not an image digest") {
		t.Fatalf("a failed pull answered %v", err)
	}
}

func TestAppsServiceImagesKeepsDigests(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("b", 64)
	restore := appsDocker
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "stack" && args[len(args)-1] == "nex-111111111111":
			return []byte("nex-111111111111_web\nnex-111111111111_db\nnex-111111111111_cache\n"), nil
		case args[0] == "service" && args[1] == "inspect" && len(args) == 7:
			return []byte("example/web" + digest + "\nexample/db:16\nexample/web" + digest + "\n"), nil
		}
		return nil, fmt.Errorf("unexpected docker %v", args)
	}
	t.Cleanup(func() { appsDocker = restore })
	images, err := appsServiceImages(context.Background(), "nex-111111111111")
	if err != nil || !slices.Equal(images, []string{"example/web" + digest}) {
		t.Fatalf("images %v %v", images, err)
	}
}
