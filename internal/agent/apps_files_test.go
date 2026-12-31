// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"golang.org/x/sys/unix"
)

func TestAppFilesOperationsAndConflicts(t *testing.T) {
	root := t.TempDir()
	ctx := context.Background()
	run := func(q protocol.AppFilesRequest) protocol.AppFilesResult {
		t.Helper()
		q.Volume = "CONFIG"
		out, e := appFilesAt(ctx, root, "app:CONFIG", q)
		if e != nil {
			t.Fatal(q.Operation, e)
		}
		return out
	}
	bad := func(q protocol.AppFilesRequest) {
		t.Helper()
		q.Volume = "CONFIG"
		if _, e := appFilesAt(ctx, root, "app:CONFIG", q); e == nil {
			t.Fatalf("accepted %+v", q)
		}
	}
	run(protocol.AppFilesRequest{Operation: "mkdir", Path: "folder"})
	data := []byte{0, 255, 1, 2}
	out := run(protocol.AppFilesRequest{Operation: "upload", Path: "folder/data", Content: data})
	got := run(protocol.AppFilesRequest{Operation: "download", Path: "folder/data"})
	if !bytes.Equal(got.Content, data) || got.Identity != out.Identity {
		t.Fatal(got)
	}
	bad(protocol.AppFilesRequest{Operation: "write", Path: "folder/data", Content: []byte("wrong")})
	bad(protocol.AppFilesRequest{Operation: "write", Path: "folder/data", Content: []byte("wrong"), Overwrite: true, DestinationIdentity: "stale"})
	out = run(protocol.AppFilesRequest{Operation: "write", Path: "folder/data", Content: []byte("new"), Overwrite: true, DestinationIdentity: out.Identity})
	run(protocol.AppFilesRequest{Operation: "copy", Path: "folder/data", Identity: out.Identity, Destination: "copy"})
	copyID := run(protocol.AppFilesRequest{Operation: "read", Path: "copy"}).Identity
	run(protocol.AppFilesRequest{Operation: "move", Path: "copy", Identity: copyID, Destination: "moved"})
	movedID := run(protocol.AppFilesRequest{Operation: "read", Path: "moved"}).Identity
	run(protocol.AppFilesRequest{Operation: "rename", Path: "moved", Identity: movedID, Destination: "renamed"})
	id := run(protocol.AppFilesRequest{Operation: "read", Path: "renamed"}).Identity
	run(protocol.AppFilesRequest{Operation: "delete", Path: "renamed", Identity: id})
	// Retrying a stale destructive request fails, rather than acting on another entry.
	bad(protocol.AppFilesRequest{Operation: "delete", Path: "renamed", Identity: id})
	listing := run(protocol.AppFilesRequest{Operation: "list"})
	if len(listing.Entries) != 1 || listing.Entries[0].Name != "folder" {
		t.Fatal(listing)
	}
	bad(protocol.AppFilesRequest{Operation: "delete", Path: "folder", Identity: listing.Entries[0].Identity})
	bad(protocol.AppFilesRequest{Operation: "copy", Path: "folder", Identity: listing.Entries[0].Identity, Destination: "recursive"})
}

func TestAppFilesContainmentAndBounds(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	ctx := context.Background()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("secret"), 0600)
	os.Symlink(outside, filepath.Join(root, "link"))
	os.Link(filepath.Join(outside, "secret"), filepath.Join(root, "hard"))
	os.WriteFile(filepath.Join(root, "big"), make([]byte, protocol.AppFileBytesLimit+1), 0600)
	for _, q := range []protocol.AppFilesRequest{{Operation: "read", Path: "../secret"}, {Operation: "read", Path: "link/secret"}, {Operation: "read", Path: "hard"}, {Operation: "read", Path: "big"}, {Operation: "write", Path: "link/secret"}, {Operation: "delete", Path: "", Identity: "x"}, {Operation: "write", Path: "big", Content: make([]byte, protocol.AppFileBytesLimit+1)}} {
		q.Volume = "CONFIG"
		if _, e := appFilesAt(ctx, root, "app", q); e == nil {
			t.Fatalf("accepted %+v", q)
		}
	}
	for i := 0; i < protocol.AppFileEntriesLimit; i++ {
		f, e := os.CreateTemp(root, "entry")
		if e != nil {
			t.Fatal(e)
		}
		f.Close()
	}
	if _, e := appFilesAt(ctx, root, "app", protocol.AppFilesRequest{Operation: "list", Volume: "CONFIG"}); e == nil {
		t.Fatal("unbounded list")
	}
	b, _ := os.ReadFile(filepath.Join(outside, "secret"))
	if string(b) != "secret" {
		t.Fatal("outside changed")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, e := appFilesAt(canceled, root, "app", protocol.AppFilesRequest{Operation: "list", Volume: "CONFIG"}); e == nil {
		t.Fatal("ignored cancellation")
	}
}

func TestAppFilesRoutesToOwnerAndRejectsUnknownMounts(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	membership, e := Membership(master)
	if e != nil {
		t.Fatal(e)
	}
	app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Settings: *appsSettings("Notes")}
	app.Settings.HostIDs = []string{"member-1"}
	apps := protocol.ClusterApps{Applications: []protocol.Application{app}}
	old := appFilesExecute
	defer func() { appFilesExecute = old }()
	calls := 0
	appFilesExecute = func(ctx context.Context, r appFilesHostRequest) (protocol.AppFilesResult, error) {
		calls++
		if r.AppID != app.ID || r.Volume == "" || r.Files.Volume != "CONFIG" {
			t.Errorf("wrong scope %+v", r)
		}
		return protocol.AppFilesResult{Content: []byte("owner data")}, nil
	}
	query := protocol.AppsQuery{ApplicationID: app.ID, Files: &protocol.AppFilesRequest{Operation: "read", Volume: "CONFIG", Path: "data"}}
	out, e := appsFiles(context.Background(), master, membership, apps, query)
	if e != nil || string(out.Content) != "owner data" || calls != 1 {
		t.Fatal(out, e, calls)
	}
	// Member mutations use the same authenticated owner route after replica validation.
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err != nil {
		t.Fatal(err)
	}
	query.Files.Operation = "mkdir"
	state.Membership.Apps = &apps
	if err = saveClusterPeer(master, state); err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Unlock()
	membership, e = Membership(master)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { _, err := appsFiles(context.Background(), master, membership, apps, query); done <- err }()
	select {
	case e = <-done:
		if e != nil || calls != 2 {
			t.Fatal("member mutation failed", e, calls)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("member mutation deadlocked across peer authentication")
	}
	if _, e = appFilesPeer(context.Background(), master, member.State.HostID, appFilesHostRequest{AppID: app.ID, Volume: appspec.VolumeName(app.ID, "CONFIG"), Files: *query.Files}); e == nil || calls != 2 {
		t.Fatal("delayed peer mutation executed", e, calls)
	}
	query.Files.Operation = "read"
	query.Files.Volume = "undeclared"
	if _, e = appsFiles(context.Background(), master, membership, apps, query); e == nil || calls != 2 {
		t.Fatal("unknown mount reached host")
	}
	query.Files.Volume = "CONFIG"
	apps.Applications[0].Settings.HostIDs = nil
	if _, e = appsFiles(context.Background(), master, membership, apps, query); e == nil {
		t.Fatal("guessed owner")
	}
	w := httptest.NewRecorder()
	ClusterAppsHandler(member).ServeHTTP(w, httptest.NewRequest(http.MethodPost, clusterAppsPath+"files", nil))
	if w.Code != 401 {
		t.Fatal("unauthenticated peer", w.Code)
	}
	current, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	req := appFilesHostRequest{AppID: app.ID, Volume: appspec.VolumeName(app.ID, "CONFIG"), Generation: current.Apps.Generation, MembershipGeneration: current.Generation, Files: protocol.AppFilesRequest{Operation: "mkdir", Volume: "CONFIG", Path: "new"}}
	clusterPeerMu.Lock()
	memberState, err := loadClusterPeer(member)
	if err != nil {
		t.Fatal(err)
	}
	memberState.Transfer = &clusterTransferRecord{Frozen: true}
	if err := saveClusterPeer(member, memberState); err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Unlock()
	if _, err := appFilesPeer(context.Background(), master, member.State.HostID, req); err == nil || !strings.Contains(err.Error(), "frozen") || calls != 2 {
		t.Fatal("member authority freeze was bypassed", err, calls)
	}
	clusterPeerMu.Lock()
	memberState.Transfer = nil
	for i := range memberState.Membership.Members {
		if memberState.Membership.Members[i].HostID == master.State.HostID {
			memberState.Membership.Members[i].CertificateSHA256 = strings.Repeat("0", 64)
		}
	}
	if err := saveClusterPeer(member, memberState); err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Unlock()
	if _, err := appFilesPeer(context.Background(), master, member.State.HostID, req); err == nil || !strings.Contains(err.Error(), "401") || calls != 2 {
		t.Fatal("former master certificate was admitted", err, calls)
	}
}

func appFilesAt(ctx context.Context, dir, scope string, q protocol.AppFilesRequest) (protocol.AppFilesResult, error) {
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return protocol.AppFilesResult{}, err
	}
	defer unix.Close(fd)
	return appFilesInRoot(ctx, fd, scope, q)
}

func TestAppFilesMutationRechecksQueuedPlacementAndAuthority(t *testing.T) {
	for _, change := range []string{"placement", "freeze", "handoff"} {
		t.Run(change, func(t *testing.T) {
			s := peerStore(t, "master-1", "cluster-1")
			if err := EnsureClusterMembership(s); err != nil {
				t.Fatal(err)
			}
			clusterPeerMu.Lock()
			state, err := loadClusterPeer(s)
			if err != nil {
				t.Fatal(err)
			}
			app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Settings: *appsSettings("Notes")}
			app.Settings.HostIDs = []string{s.State.HostID}
			state.Membership.Apps = &protocol.ClusterApps{Applications: []protocol.Application{app}}
			if err = saveClusterPeer(s, state); err != nil {
				t.Fatal(err)
			}
			clusterPeerMu.Unlock()
			m, a, err := clusterApps(s)
			if err != nil {
				t.Fatal(err)
			}
			oldExecute := appFilesExecute
			defer func() { appFilesExecute = oldExecute }()
			calls := 0
			appFilesExecute = func(context.Context, appFilesHostRequest) (protocol.AppFilesResult, error) {
				calls++
				return protocol.AppFilesResult{}, nil
			}
			appsFilesChangeMu.Lock()
			result := make(chan error, 1)
			go func() {
				_, err := appsFiles(context.Background(), s, m, a, protocol.AppsQuery{ApplicationID: app.ID, Files: &protocol.AppFilesRequest{Operation: "mkdir", Volume: "CONFIG", Path: "new"}})
				result <- err
			}()
			clusterPeerMu.Lock()
			switch change {
			case "placement":
				state.Membership.Apps.Applications[0].Settings.HostIDs = []string{"other-host"}
			case "freeze":
				state.Transfer = &clusterTransferRecord{Frozen: true}
			case "handoff":
				state.Transfer = &clusterTransferRecord{HandedOff: true}
			}
			if err = saveClusterPeer(s, state); err != nil {
				t.Fatal(err)
			}
			clusterPeerMu.Unlock()
			appsFilesChangeMu.Unlock()
			select {
			case err = <-result:
				if err == nil || calls != 0 {
					t.Fatalf("queued stale mutation executed: %v, calls %d", err, calls)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("file request deadlocked")
			}
		})
	}
}

func TestAppFilesNamespaceSyncFailureReportsUncertainOutcome(t *testing.T) {
	fd, err := unix.Open(t.TempDir(), unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err = syncAppFileDirectories(fd); err == nil || !strings.Contains(err.Error(), "outcome uncertain") {
		t.Fatalf("sync failure reported as definite result: %v", err)
	}
}

func TestAppFilesLocalMutationWhileRunning(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	oldExecute := appFilesExecute
	defer func() { appFilesExecute = oldExecute }()
	calls := 0
	appFilesExecute = func(context.Context, appFilesHostRequest) (protocol.AppFilesResult, error) {
		calls++
		if clusterPeerMu.TryLock() {
			clusterPeerMu.Unlock()
			t.Error("authority is not locked through file execution")
		}
		return protocol.AppFilesResult{}, nil
	}
	app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Desired: protocol.AppRunning, Revision: 3, Settings: *appsSettings("Notes")}
	app.Settings.HostIDs = []string{s.State.HostID}
	expectedRevision := app.Revision
	run := func() error {
		clusterPeerMu.Lock()
		state, err := loadClusterPeer(s)
		if err != nil {
			t.Fatal(err)
		}
		state.Membership.Apps = &protocol.ClusterApps{Applications: []protocol.Application{app}}
		if err = saveClusterPeer(s, state); err != nil {
			t.Fatal(err)
		}
		clusterPeerMu.Unlock()
		m, a, err := clusterApps(s)
		if err != nil {
			t.Fatal(err)
		}
		_, err = appsFiles(context.Background(), s, m, a, protocol.AppsQuery{ApplicationID: app.ID, Files: &protocol.AppFilesRequest{Operation: "mkdir", ExpectedRevision: expectedRevision, Volume: "CONFIG", Path: "new"}})
		return err
	}
	expectedRevision = 2
	if err := run(); err == nil || calls != 0 {
		t.Fatalf("stale UI revision allowed: %v, calls %d", err, calls)
	}
	expectedRevision = app.Revision
	if err := run(); err != nil || calls != 1 {
		t.Fatalf("running application file change: %v, calls %d", err, calls)
	}
}

func TestAppFilesReplacedParentRefusesStaleDelete(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Join(root, "folder")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "data"), []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	q := protocol.AppFilesRequest{Operation: "read", Volume: "CONFIG", Path: "folder/data"}
	out, err := appFilesAt(context.Background(), root, "app:CONFIG", q)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(parent, parent+"-old"); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(parent, "data"), []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	q.Operation, q.Identity = "delete", out.Identity
	if _, err = appFilesAt(context.Background(), root, "app:CONFIG", q); err == nil {
		t.Fatal("deleted replacement")
	}
	for _, dir := range []string{parent, parent + "-old"} {
		if _, err = os.Stat(filepath.Join(dir, "data")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAppFilesAppliedNamespaceSyncFailure(t *testing.T) {
	old := appFilesSyncDirectory
	defer func() { appFilesSyncDirectory = old }()
	for _, operation := range []string{"mkdir", "delete", "move", "rename", "copy", "write", "upload"} {
		t.Run(operation, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "source"), []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			out, err := appFilesAt(context.Background(), root, "app", protocol.AppFilesRequest{Operation: "read", Volume: "CONFIG", Path: "source"})
			if err != nil {
				t.Fatal(err)
			}
			q := protocol.AppFilesRequest{Operation: operation, Volume: "CONFIG", Path: "source", Identity: out.Identity, Destination: "target"}
			switch operation {
			case "mkdir", "write", "upload":
				q.Path, q.Identity, q.Destination = "target", "", ""
			case "delete":
				q.Destination = ""
			}
			appFilesSyncDirectory = func(int) error { return errors.New("injected directory sync failure") }
			_, err = appFilesAt(context.Background(), root, "app", q)
			appFilesSyncDirectory = old
			if err == nil || !strings.Contains(err.Error(), "outcome uncertain") {
				t.Fatalf("lost ambiguous result: %v", err)
			}
			if operation == "delete" {
				if _, err = os.Stat(filepath.Join(root, "source")); !os.IsNotExist(err) {
					t.Fatalf("delete did not apply: %v", err)
				}
			} else if _, err = os.Stat(filepath.Join(root, "target")); err != nil {
				t.Fatalf("operation did not apply: %v", err)
			}
		})
	}
}

// Exercise the real mTLS path: locks are process globals in these tests, so
// retaining the master's peer lock during the request would deadlock this test.
func TestAppFilesMemberLostReplyDrainsBeforeReconcileAndRejectsOldOwner(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Settings: *appsSettings("Notes")}
	app.Settings.HostIDs = []string{member.State.HostID}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err != nil {
		t.Fatal(err)
	}
	state.Membership.Apps = &protocol.ClusterApps{Generation: 1, Applications: []protocol.Application{app}}
	if err = saveClusterPeer(master, state); err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Unlock()
	if err = PushClusterAuthorityReplicas(context.Background(), master, 20*time.Second); err != nil {
		t.Fatal(err)
	}
	m, a, err := clusterApps(master)
	if err != nil {
		t.Fatal(err)
	}
	req := appFilesHostRequest{AppID: app.ID, Volume: appspec.VolumeName(app.ID, "CONFIG"), Generation: a.Generation, MembershipGeneration: m.Generation, Files: protocol.AppFilesRequest{Operation: "write", Volume: "CONFIG", Path: "config", Content: []byte("applied")}}
	entered, release := make(chan struct{}), make(chan struct{})
	root := t.TempDir()
	old := appFilesExecute
	defer func() { appFilesExecute = old }()
	appFilesExecute = func(ctx context.Context, req appFilesHostRequest) (protocol.AppFilesResult, error) {
		if clusterPeerMu.TryLock() {
			clusterPeerMu.Unlock()
			t.Error("member authority not fenced")
		}
		if clusterReplicaMu.TryLock() {
			clusterReplicaMu.Unlock()
			t.Error("member replica not fenced")
		}
		out, err := appFilesAt(context.Background(), root, app.ID+":CONFIG", req.Files)
		close(entered)
		<-release // Simulate a filesystem call unwinding after the caller times out.
		return out, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := appFilesPeer(ctx, master, member.State.HostID, req); result <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("mutation did not start")
	}
	<-ctx.Done()
	select {
	case err = <-result:
		if err == nil || !strings.Contains(err.Error(), "outcome uncertain") {
			t.Errorf("lost reply: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("cancel did not return")
	}
	fenced := make(chan error, 1)
	go func() { fenced <- appsFilesReconcileFence(context.Background(), master, m, a) }()
	select {
	case err := <-fenced:
		t.Errorf("reconciliation passed unfinished mutation: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	close(release)
	select {
	case err = <-fenced:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reconcile barrier deadlocked")
	}
	// A safe retry does not overwrite the now-present file, even though its reply was lost.
	appFilesExecute = func(ctx context.Context, req appFilesHostRequest) (protocol.AppFilesResult, error) {
		return appFilesAt(ctx, root, app.ID+":CONFIG", req.Files)
	}
	if _, err := appFilesPeer(context.Background(), master, member.State.HostID, req); err == nil {
		t.Fatal("retried write replaced an existing file")
	}
	b, err := os.ReadFile(filepath.Join(root, "config"))
	if err != nil || string(b) != "applied" {
		t.Fatal(string(b), err)
	}
	// Persist a seal before the master commits any new placement. A restart and
	// re-delivery of the same replica must retain it, or a delayed request could
	// become writable again while the master is still retrying its state write.
	seal := req
	seal.Fence, seal.Seal = true, true
	if _, err := appFilesPeer(context.Background(), master, member.State.HostID, seal); err != nil {
		t.Fatal(err)
	}
	ClearClusterReplicaStateForTest(member)
	clusterReplicaMu.Lock()
	stored, err := loadClusterReplicaUnchecked(member)
	clusterReplicaMu.Unlock()
	if err != nil || stored == nil || stored.AppFilesSealed[app.ID] != req.Generation+1 {
		t.Fatal("seal was not durable", stored, err)
	}
	admitted, _ := clusterMemberByID(m, master.State.HostID)
	if _, err := acceptClusterAuthorityReplica(member, admitted, stored.Replica); err != nil {
		t.Fatal(err)
	}
	req.Files.Path = "delayed-config"
	if _, err := appFilesPeer(context.Background(), master, member.State.HostID, req); err == nil || !strings.Contains(err.Error(), "sealed") {
		t.Fatal("delayed old request bypassed durable seal", err)
	}
	// A fresh master-routed mutation advances the durable generation, so an
	// interrupted configuration commit does not strand the operator's file access.
	fresh := req.Files
	fresh.Path = "fresh-config"
	if _, err := appsFiles(context.Background(), master, m, a, protocol.AppsQuery{ApplicationID: app.ID, Files: &fresh}); err != nil {
		t.Fatal("fresh mutation could not supersede interrupted seal", err)
	}
	now, err := Membership(master)
	if err != nil || now.Apps.Generation <= req.Generation {
		t.Fatal("fresh mutation did not consume a generation", now.Apps, err)
	}
	// Commit a new placement and drain its barrier. An old request arriving later
	// cannot write the former owner even while it still has the old volume.
	if err := changeClusterApps(context.Background(), master, m.ClusterID, func(next *protocol.ClusterApps) error {
		next.Applications[0].Settings.HostIDs = []string{master.State.HostID}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	m, a, err = clusterApps(master)
	if err != nil {
		t.Fatal(err)
	}
	if err = appsFilesReconcileFence(context.Background(), master, m, a); err != nil {
		t.Fatal(err)
	}
	calls := 0
	appFilesExecute = func(context.Context, appFilesHostRequest) (protocol.AppFilesResult, error) {
		calls++
		return protocol.AppFilesResult{}, nil
	}
	if _, err := appFilesPeer(context.Background(), master, member.State.HostID, req); err == nil || calls != 0 {
		t.Fatal("old-generation request wrote former owner", err, calls)
	}
	req.Generation = a.Generation
	if _, err := appFilesPeer(context.Background(), master, member.State.HostID, req); err == nil || calls != 0 {
		t.Fatal("new-generation wrong-owner request executed", err, calls)
	}
}

// A running application's files can change. While a backup or restore holds it, its member owner
// refuses a write itself, and a delayed request from before the hold is refused by its generation.
func TestAppFilesOwnerRefusesAHeldApplication(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Desired: protocol.AppRunning, Revision: 1, Settings: *appsSettings("Notes")}
	app.Settings.HostIDs = []string{member.State.HostID}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err != nil {
		t.Fatal(err)
	}
	state.Membership.Apps = &protocol.ClusterApps{Generation: 1, Applications: []protocol.Application{app}}
	if err = saveClusterPeer(master, state); err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Unlock()
	if err = PushClusterAuthorityReplicas(context.Background(), master, 20*time.Second); err != nil {
		t.Fatal(err)
	}
	m, before, err := clusterApps(master)
	if err != nil {
		t.Fatal(err)
	}
	if err = changeClusterApps(context.Background(), master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].BackupHold = &protocol.AppBackupHold{OperationID: "restore-1", Since: time.Now().UTC()}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err = PushClusterAuthorityReplicas(context.Background(), master, 20*time.Second); err != nil {
		t.Fatal(err)
	}
	_, held, err := clusterApps(master)
	if err != nil {
		t.Fatal(err)
	}
	old := appFilesExecute
	defer func() { appFilesExecute = old }()
	appFilesExecute = func(context.Context, appFilesHostRequest) (protocol.AppFilesResult, error) {
		t.Error("held application's folder was written")
		return protocol.AppFilesResult{}, nil
	}
	req := appFilesHostRequest{AppID: app.ID, Volume: appspec.VolumeName(app.ID, "CONFIG"), Generation: held.Generation, MembershipGeneration: m.Generation,
		Files: protocol.AppFilesRequest{Operation: "write", ExpectedRevision: app.Revision, Volume: "CONFIG", Path: "config", Content: []byte("late")}}
	if _, err = appFilesPeer(context.Background(), master, member.State.HostID, req); err == nil || !strings.Contains(err.Error(), "backup or restore") {
		t.Fatalf("owner accepted a write under a backup hold: %v", err)
	}
	req.Generation = before.Generation
	if _, err = appFilesPeer(context.Background(), master, member.State.HostID, req); err == nil || !strings.Contains(err.Error(), "authority replica changed") {
		t.Fatalf("owner accepted a delayed write from before the hold: %v", err)
	}
}

func TestAppFilesReconcileBarrierFailurePreventsNativeWork(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	server := serveMemberPeer(t, master, member)
	setMemberPeerOrigin(t, master, master.State.HostID, "https://192.0.2.10:7443")
	handler := server.Config.Handler
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == clusterAppsPath+"files" {
			http.Error(w, "member fence unavailable", http.StatusConflict)
			return
		}
		handler.ServeHTTP(w, r)
	})
	f := newFakeCluster(t)
	settings := appsSettings("Notes")
	settings.HostIDs = []string{member.State.HostID}
	if r := ExecuteApps(context.Background(), master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(context.Background(), master, f)
	}
	app := appsRecord(t, master).Applications[0]
	if f.saw("stack deploy") {
		t.Fatal("deploy bypassed unsuccessful file fence", f.calls)
	}
	if appsPrevious().Apps[app.ID].Error == "" {
		t.Fatal("barrier failure was not reported")
	}

}

func TestAppFilesEjectRequiresFinishedOwnershipAndCleanup(t *testing.T) {
	app := protocol.Application{Settings: *appsSettings("Notes")}
	app.Settings.HostIDs = []string{"member-1"}
	m := protocol.ClusterMembership{Apps: &protocol.ClusterApps{Applications: []protocol.Application{app}}}
	if appsFilesEjectRefusal(m, "member-1") == nil {
		t.Fatal("ejected file owner")
	}
	m.Apps.Applications[0].Settings.HostIDs = []string{"other-host"}
	m.Apps.Applications[0].Move = &protocol.AppMove{From: "member-1", To: "other-host", Phase: protocol.AppMoveClean}
	if appsFilesEjectRefusal(m, "member-1") == nil {
		t.Fatal("ejected unfinished cleanup owner")
	}
	m.Apps.Applications = nil
	m.Apps.Removals = []protocol.AppRemoval{{Application: app}}
	if appsFilesEjectRefusal(m, "member-1") == nil {
		t.Fatal("ejected unfinished removal owner")
	}
	m.Apps.Removals = nil
	if err := appsFilesEjectRefusal(m, "member-1"); err != nil {
		t.Fatal(err)
	}
}

func TestAppFilesUnrelatedOfflineMemberDoesNotBlockHealthyApplication(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	server := serveMemberPeer(t, master, member)
	setMemberPeerOrigin(t, master, master.State.HostID, "https://192.0.2.10:7443")
	f := newFakeCluster(t)
	if r := ExecuteApps(context.Background(), master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Healthy")})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(context.Background(), master, f)
	}
	app := appsRecord(t, master).Applications[0]
	if r := ExecuteApps(context.Background(), master, appsCommand("restart", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, Action: protocol.AppPowerRestart})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	f.calls = nil
	server.Close()
	f.silent[member.State.HostID] = true
	appsPass(context.Background(), master, f)
	if !f.saw("service update --force") {
		t.Fatal("unrelated offline member blocked restart", appsPrevious(), f.calls)
	}
}

func TestAppFilesOfflineApplicationDoesNotBlockOtherApplication(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	server := serveMemberPeer(t, master, member)
	setMemberPeerOrigin(t, master, master.State.HostID, "https://192.0.2.10:7443")
	handler := server.Config.Handler
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == clusterAppsPath+"files" {
			http.Error(w, "offline file owner", http.StatusConflict)
			return
		}
		handler.ServeHTTP(w, r)
	})
	f := newFakeCluster(t)
	settings := appsSettings("Offline")
	settings.HostIDs = []string{member.State.HostID}
	for i, settings := range []*protocol.AppSettings{settings, appsSettings("Healthy")} {
		settings.Answers = map[string]string{"PORT": fmt.Sprint(8080 + i)}
		if r := ExecuteApps(context.Background(), master, appsCommand(fmt.Sprintf("install-%d", i), protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings})); r.Status != "succeeded" {
			t.Fatal(r)
		}
	}
	for range 3 {
		appsPass(context.Background(), master, f)
	}
	for _, app := range appsRecord(t, master).Applications {
		deployed := f.deployed[app.StackName()] != ""
		if deployed != (app.Settings.Name == "Healthy") {
			t.Fatal("application fence was not isolated", app.Settings.Name, deployed)
		}
	}
}

// Folders on a host's own disk need one copy pinned to one host. An unpinned copy whose folders
// are all on shares is served by the host running it, else the master, else another app host.
func TestAppFilesHostChoice(t *testing.T) {
	m := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Members: []protocol.ClusterMember{{HostID: "master-1", Status: "ready"}, {HostID: "member-1", Status: "ready"}, {HostID: "member-2", Status: "ready"}, {HostID: "member-3", Status: "joining"}}}
	shared := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Settings: protocol.AppSettings{Copies: 1, Storage: []protocol.AppStorage{{Variable: "CONFIG", Target: "share-1"}, {Variable: "DATA", Target: "share-2"}}}}
	// A copy of an app with several services is several tasks on one host; Hosts names it once.
	running := appsObservation{ClusterID: "cluster-1", Apps: map[string]appsSeenApp{shared.ID: {Hosts: []string{"member-1"}, Copies: []protocol.AppCopy{{Task: "task-1", HostID: "member-1"}, {Task: "task-2", HostID: "member-1"}}}}}
	stopped := appsObservation{ClusterID: "cluster-1"}
	choose := func(app protocol.Application, a protocol.ClusterApps, seen appsObservation) (string, error) {
		return appsFilesHost(m, a, app, "master-1", seen)
	}
	for _, c := range []struct {
		why  string
		a    protocol.ClusterApps
		seen appsObservation
		want string
	}{
		{"the copy's host", protocol.ClusterApps{}, running, "member-1"},
		{"the master while no copy runs", protocol.ClusterApps{}, stopped, "master-1"},
		{"the master for another cluster's observation", protocol.ClusterApps{}, appsObservation{ClusterID: "other-cluster", Apps: running.Apps}, "master-1"},
		{"the master when the copy's host runs no applications", protocol.ClusterApps{Hosts: map[string]protocol.AppsHost{"member-1": {}}}, running, "master-1"},
		{"another app host when the master runs none", protocol.ClusterApps{Hosts: map[string]protocol.AppsHost{"master-1": {}}}, stopped, "member-1"},
		{"the master when the copy's host is not ready", protocol.ClusterApps{}, appsObservation{ClusterID: "cluster-1", Apps: map[string]appsSeenApp{shared.ID: {Hosts: []string{"member-3"}}}}, "master-1"},
		{"the master when the copy's host left the cluster", protocol.ClusterApps{}, appsObservation{ClusterID: "cluster-1", Apps: map[string]appsSeenApp{shared.ID: {Hosts: []string{"gone-1"}}}}, "master-1"},
	} {
		if host, err := choose(shared, c.a, c.seen); err != nil || host != c.want {
			t.Fatal(c.why, host, err)
		}
	}
	if _, err := choose(shared, protocol.ClusterApps{Hosts: map[string]protocol.AppsHost{"master-1": {}, "member-1": {}, "member-2": {}}}, running); err == nil {
		t.Fatal("served a share from a host that runs no applications")
	}
	limited := shared
	limited.Settings.HostIDs = []string{"member-1", "member-2"}
	if host, err := choose(limited, protocol.ClusterApps{}, stopped); err != nil || host != "member-1" {
		t.Fatal("stopped app not served by a host it may use", host, err)
	}
	if host, err := choose(limited, protocol.ClusterApps{}, running); err != nil || host != "member-1" {
		t.Fatal(host, err)
	}
	mixed := shared
	mixed.Settings.Storage = append(slices.Clone(shared.Settings.Storage), protocol.AppStorage{Variable: "CACHE", Target: protocol.AppStorageHost})
	if _, err := choose(mixed, protocol.ClusterApps{}, running); err == nil || !strings.Contains(err.Error(), "pinned to one host") {
		t.Fatal("unpinned app with a local folder was allowed", err)
	}
	mount := shared
	mount.Settings.Advanced.Mounts = []protocol.AppMount{{Service: "web", Path: "/cache", Storage: protocol.AppStorage{Variable: "CACHE", Target: protocol.AppStorageHost}}}
	if _, err := choose(mount, protocol.ClusterApps{}, running); err == nil {
		t.Fatal("unpinned app with a local mount was allowed")
	}
	mixed.Settings.HostIDs = []string{"member-2"}
	if host, err := choose(mixed, protocol.ClusterApps{}, running); err != nil || host != "member-2" {
		t.Fatal("pinned app with a local folder not served by its owner", host, err)
	}
	replicated := shared
	replicated.Settings.Copies = 2
	if _, err := choose(replicated, protocol.ClusterApps{}, running); err == nil {
		t.Fatal("several copies were allowed")
	}
	replicated.Settings.HostIDs = []string{"member-1"}
	if _, err := choose(replicated, protocol.ClusterApps{}, running); err == nil {
		t.Fatal("several pinned copies were allowed")
	}
}

// A member serves an unpinned app's share folder whether or not the app runs there, but only the
// bind its record names for that folder.
func TestAppFilesSharedMemberServesItsBind(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Desired: protocol.AppRunning, Revision: 1,
		Settings: protocol.AppSettings{Name: "Notes", Copies: 1, Storage: []protocol.AppStorage{{Variable: "CONFIG", Target: "share-1", Path: "notes"}}}}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err != nil {
		t.Fatal(err)
	}
	state.Membership.Apps = &protocol.ClusterApps{Generation: 1, Applications: []protocol.Application{app}}
	if err = saveClusterPeer(master, state); err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Unlock()
	if err = PushClusterAuthorityReplicas(context.Background(), master, 20*time.Second); err != nil {
		t.Fatal(err)
	}
	clusterReplicaMu.Lock()
	stored, err := loadClusterReplicaUnchecked(member)
	if err == nil {
		stored.Replica.Storage = append(stored.Replica.Storage, protocol.StorageRegistration{ID: "share-1", Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export", Directory: "apps"}}})
		err = saveClusterReplica(member, *stored)
	}
	clusterReplicaMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	m, a, err := clusterApps(master)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	oldExecute := appFilesExecute
	defer func() { appFilesExecute = oldExecute }()
	appFilesExecute = func(context.Context, appFilesHostRequest) (protocol.AppFilesResult, error) {
		calls++
		return protocol.AppFilesResult{}, nil
	}
	req := appFilesHostRequest{AppID: app.ID, Generation: a.Generation, MembershipGeneration: m.Generation,
		Bind:  &protocol.AppsBind{Name: appspec.StorageBindName(app.ID, app.Settings.Storage[0]), StorageID: "share-1", Directory: "apps", Path: "notes"},
		Files: protocol.AppFilesRequest{Operation: "mkdir", ExpectedRevision: app.Revision, Volume: "CONFIG", Path: "new"}}
	if _, err = appFilesPeer(context.Background(), master, member.State.HostID, req); err != nil || calls != 1 {
		t.Fatal("member refused a change to the bind its record names", err, calls)
	}
	req.Bind.Path = "elsewhere"
	if _, err = appFilesPeer(context.Background(), master, member.State.HostID, req); err == nil || calls != 1 {
		t.Fatal("member accepted a bind the record does not name", err, calls)
	}
}
