// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func randomFileSuffix() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// appFilesHostRequest is sent only by the authenticated current master, after resolving
// application membership and placement. A caller cannot supply a host filesystem path.
type appFilesHostRequest struct {
	Generation           uint64                   `json:"generation"`
	MembershipGeneration uint64                   `json:"membership_generation"`
	Seal                 bool                     `json:"seal,omitempty"`
	Fence                bool                     `json:"fence,omitempty"`
	AppID                string                   `json:"app_id"`
	Volume               string                   `json:"volume"`
	Bind                 *protocol.AppsBind       `json:"bind,omitempty"`
	Files                protocol.AppFilesRequest `json:"files"`
}

var appsFilesChangeMu sync.Mutex

var appFilesExecute = func(ctx context.Context, req appFilesHostRequest) (protocol.AppFilesResult, error) {
	root, release, err := vmhost.OpenAppFilesOperation(ctx, req.Volume, req.Bind)
	if err != nil {
		return protocol.AppFilesResult{}, err
	}
	defer release()
	defer root.Close()
	return appFilesInRoot(ctx, int(root.Fd()), req.AppID+":"+req.Files.Volume, req.Files)
}

func appsFiles(ctx context.Context, s *Store, m protocol.ClusterMembership, a protocol.ClusterApps, q protocol.AppsQuery) (*protocol.AppFilesResult, error) {
	mutation := appFilesMutation(*q.Files)
	peerLocked := false
	defer func() {
		if peerLocked {
			clusterPeerMu.Unlock()
		}
	}()
	if mutation {
		appsFilesChangeMu.Lock()
		defer appsFilesChangeMu.Unlock()
		clusterPeerMu.Lock()
		peerLocked = true
		state, err := loadClusterPeer(s)
		if err != nil {
			return nil, err
		}
		if err = clusterAuthorityWritable(state); err != nil {
			return nil, err
		}
		if state.Membership.MasterHostID != s.State.HostID || !sameAppsJSON(state.Membership, m) || !sameAppsJSON(copyClusterApps(state.Membership.Apps), a) {
			return nil, errors.New("application authority or placement changed; reload before retrying")
		}
		if err = ctx.Err(); err != nil {
			return nil, err
		}
	}
	var app *protocol.Application
	for i := range a.Applications {
		if a.Applications[i].ID == q.ApplicationID {
			app = &a.Applications[i]
			break
		}
	}
	if app == nil {
		return nil, errors.New("no such application")
	}
	if mutation && q.Files.ExpectedRevision != app.Revision {
		return nil, errors.New("application changed since this folder was opened; refresh before changing files")
	}
	if app.Moving() {
		return nil, errors.New("application is moving; retry after it finishes")
	}
	// A backup or restore reads or replaces its folders meanwhile.
	if app.BackupHold != nil {
		return nil, errAppBackupHeld
	}
	storages := appsStorages(*app)
	if q.Files.Operation == "volumes" {
		out := &protocol.AppFilesResult{}
		seen := map[string]bool{}
		for _, st := range storages {
			if !seen[st.Variable] {
				out.Volumes = append(out.Volumes, st.Variable)
				seen[st.Variable] = true
			}
		}
		sort.Strings(out.Volumes)
		return out, nil
	}
	var storage *protocol.AppStorage
	for i := range storages {
		if storages[i].Variable == q.Files.Volume {
			storage = &storages[i]
			break
		}
	}
	if storage == nil {
		return nil, errors.New("no such declared persistent storage volume")
	}
	host, err := appsFilesHost(m, a, *app, s.State.HostID, appsPrevious())
	if err != nil {
		return nil, err
	}
	req := appFilesHostRequest{AppID: app.ID, Files: *q.Files, Generation: a.Generation, MembershipGeneration: m.Generation}
	if storage.Target == protocol.AppStorageHost {
		req.Volume = appspec.VolumeName(app.ID, storage.Variable)
	} else {
		dirs, err := appsShareDirectories(s)
		if err != nil {
			return nil, err
		}
		directory, ok := dirs[storage.Target]
		if !ok {
			return nil, errors.New("storage registration unavailable")
		}
		req.Bind = &protocol.AppsBind{Name: appspec.StorageBindName(app.ID, *storage), StorageID: storage.Target, Directory: directory, Path: appsSharePath(*app, *storage)}
	}
	var out protocol.AppFilesResult
	if host == s.State.HostID {
		out, err = appFilesExecute(ctx, req)
	} else {
		if mutation {
			// A fresh mutation consumes a durable apps generation even if the
			// filesystem outcome is unknown. It cannot reopen a generation sealed
			// by an interrupted placement change or replay a delayed old request.
			state, e := loadClusterPeer(s)
			if e != nil {
				return nil, e
			}
			next := copyClusterApps(state.Membership.Apps)
			if next.Generation == ^uint64(0) {
				return nil, errors.New("application generation exhausted")
			}
			next.Generation++
			state.Membership.Apps = &next
			if e = saveClusterPeer(s, state); e != nil {
				return nil, e
			}
			a.Generation, req.Generation = next.Generation, next.Generation
		}
		// Peer construction, authentication and liveness bookkeeping take clusterPeerMu.
		// The member revalidates this snapshot under its own authority locks.
		if peerLocked {
			clusterPeerMu.Unlock()
			peerLocked = false
		}
		if mutation {
			if err = appsFilesPushOwners(ctx, s, m, a.Generation, []string{host}); err != nil {
				return nil, err
			}
		}
		out, err = appFilesPeer(ctx, s, host, req)
	}
	return &out, err
}

func appFilesPeer(ctx context.Context, s *Store, host string, req appFilesHostRequest) (out protocol.AppFilesResult, err error) {
	defer func() {
		if err != nil && (req.Fence || appFilesMutation(req.Files)) {
			err = fmt.Errorf("member file operation outcome uncertain; inspect before retrying: %w", err)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, clusterAppsHostTimeout)
	defer cancel()
	client, origin, err := appsPeer(s, host)
	if err != nil {
		return out, err
	}
	defer client.CloseIdleConnections()
	raw, err := json.Marshal(req)
	if err != nil {
		return out, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+clusterAppsPath+"files", bytes.NewReader(raw))
	if err != nil {
		return out, err
	}
	response, err := client.Do(request)
	if err != nil {
		return out, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return out, appsPeerRefusal(host, response)
	}
	err = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&out)
	return out, err
}

func serveAppFilesPeer(s *Store, w http.ResponseWriter, r *http.Request) {
	var req appFilesHostRequest
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if d.Decode(&req) != nil || (req.Seal && !req.Fence) || (!req.Fence && (req.Files.Valid() != nil || !protocol.ValidAppID(req.AppID))) {
		http.Error(w, "invalid application file request", http.StatusBadRequest)
		return
	}
	if req.Fence || appFilesMutation(req.Files) {
		// Lock order matches authority adoption. A disconnect cannot release these
		// locks before the native operation has actually returned.
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		clusterReplicaMu.Lock()
		defer clusterReplicaMu.Unlock()
		if err := validateAppFilesPeer(s, r, req); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if req.Fence {
			if req.Seal {
				stored, err := loadClusterReplicaUnchecked(s)
				if err == nil {
					if stored.AppFilesSealed == nil {
						stored.AppFilesSealed = map[string]uint64{}
					}
					stored.AppFilesSealed[req.AppID] = max(stored.AppFilesSealed[req.AppID], req.Generation+1)
					err = saveClusterReplica(s, *stored)
				}
				if err != nil {
					http.Error(w, err.Error(), http.StatusConflict)
					return
				}
			}
			json.NewEncoder(w).Encode(protocol.AppFilesResult{})
			return
		}
	} else if req.Bind != nil {
		if !strings.HasPrefix(req.Bind.Name, req.AppID+"/"+req.Files.Volume+"-") {
			http.Error(w, "invalid application bind", 400)
			return
		}
	} else if req.Volume != appspec.VolumeName(req.AppID, req.Files.Volume) {
		http.Error(w, "invalid application volume", 400)
		return
	}
	out, err := appFilesExecute(r.Context(), req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func appFilesMutation(q protocol.AppFilesRequest) bool {
	return q.Operation != "volumes" && q.Operation != "list" && q.Operation != "read" && q.Operation != "download"
}

// validateAppFilesPeer runs with peer and replica locks held. Requests may arrive
// after newer placements: the replica generation, rather than receipt order, fences them.
func validateAppFilesPeer(s *Store, r *http.Request, req appFilesHostRequest) error {
	state, err := loadClusterPeer(s)
	if err != nil {
		return err
	}
	m := state.Membership
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return errors.New("master certificate required")
	}
	leaf := r.TLS.PeerCertificates[0]
	master, ok := clusterMemberByID(m, m.MasterHostID)
	if !ok || m.MasterHostID == s.State.HostID || master.Status != "ready" || leaf.Subject.CommonName != master.HostID || fmt.Sprintf("%x", sha256.Sum256(leaf.Raw)) != master.CertificateSHA256 {
		return errors.New("master authority changed")
	}
	if err := clusterAuthorityWritable(state); err != nil {
		return err
	}
	stored, err := loadClusterReplicaUnchecked(s)
	if err != nil {
		return err
	}
	if !clusterVMReplicaAuthorityCurrent(s, m, stored) || m.Generation != req.MembershipGeneration || stored.Replica.Membership.Apps == nil || stored.Replica.Membership.Apps.Generation != req.Generation {
		return errors.New("application authority replica changed or unavailable; reload before retrying")
	}
	if req.Fence {
		if req.Seal {
			if !protocol.ValidAppID(req.AppID) || req.Generation == ^uint64(0) {
				return errors.New("invalid file generation seal")
			}
			for _, app := range stored.Replica.Membership.Apps.Applications {
				if app.ID != req.AppID {
					continue
				}
				for _, host := range appsFilesOwners(app) {
					if host == s.State.HostID {
						return nil
					}
				}
			}
			return errors.New("file generation seal does not name an application owner")
		}
		return nil
	}
	if req.Generation < stored.AppFilesSealed[req.AppID] {
		return errors.New("application file generation was sealed; reload before retrying")
	}
	for _, app := range stored.Replica.Membership.Apps.Applications {
		if app.ID != req.AppID {
			continue
		}
		pinned := len(app.Settings.HostIDs) == 1
		if app.Revision != req.Files.ExpectedRevision || app.Moving() || app.Settings.Copies != 1 || pinned && app.Settings.HostIDs[0] != s.State.HostID ||
			!pinned && (appsFilesLocal(app) || !appsFilesMayServe(*stored.Replica.Membership.Apps, app, s.State.HostID)) {
			return errors.New("application is not placed on this owner")
		}
		if app.BackupHold != nil {
			return errAppBackupHeld
		}
		for _, st := range appsStorages(app) {
			if st.Variable != req.Files.Volume {
				continue
			}
			if st.Target == protocol.AppStorageHost {
				if req.Bind == nil && req.Volume == appspec.VolumeName(app.ID, st.Variable) {
					return nil
				}
			} else if req.Bind != nil && req.Volume == "" {
				for _, reg := range stored.Replica.Storage {
					if reg.ID != st.Target {
						continue
					}
					directory := ""
					if reg.Source.NFS != nil {
						directory = reg.Source.NFS.Directory
					} else if reg.Source.SMB != nil {
						directory = reg.Source.SMB.Directory
					} else {
						continue
					}
					expected := protocol.AppsBind{Name: appspec.StorageBindName(app.ID, st), StorageID: st.Target, Directory: directory, Path: appsSharePath(app, st)}
					if *req.Bind == expected {
						return nil
					}
				}
			}
		}
	}
	return errors.New("application storage is not owned by this host")
}

// appsFilesHost requires a single application copy. Local folders also require a pin
// to their owner. For shared folders, vmhost.OpenAppFilesOperation restricts writes
// to the exact bind in the serving host's record.
func appsFilesHost(m protocol.ClusterMembership, a protocol.ClusterApps, app protocol.Application, master string, seen appsObservation) (string, error) {
	if app.Settings.Copies != 1 {
		return "", errors.New("file access requires one application copy")
	}
	var host string
	if len(app.Settings.HostIDs) == 1 {
		host = app.Settings.HostIDs[0]
	} else if appsFilesLocal(app) {
		return "", errors.New("file access requires one application copy pinned to one host")
	} else {
		var candidates []string
		// Prefer the running host so the browser and application use the same share client.
		// Stale observations affect preference only. Every candidate must pass appsFilesMayServe.
		if seen.ClusterID == m.ClusterID {
			candidates = seen.Apps[app.ID].Hosts
		}
		candidates = append(slices.Clone(candidates), master)
		for _, member := range m.Members {
			if member.Status == "ready" {
				candidates = append(candidates, member.HostID)
			}
		}
		i := slices.IndexFunc(candidates, func(h string) bool {
			member, ok := clusterMemberByID(m, h)
			return ok && member.Status == "ready" && appsFilesMayServe(a, app, h)
		})
		if i < 0 {
			return "", errors.New("no host in this cluster runs applications")
		}
		host = candidates[i]
	}
	if member, ok := clusterMemberByID(m, host); !ok || member.Status == "ejected" {
		return "", errors.New("application owner is not a current member")
	}
	return host, nil
}

// appsFilesLocal reports whether any of the application's folders is on a host's own disk.
func appsFilesLocal(app protocol.Application) bool {
	return slices.ContainsFunc(appsStorages(app), func(st protocol.AppStorage) bool { return st.Target == protocol.AppStorageHost })
}

// appsFilesMayServe reports whether host binds an unpinned application's share folders, as
// appsBindsFor does.
func appsFilesMayServe(a protocol.ClusterApps, app protocol.Application, host string) bool {
	return a.HostEnabled(host) && (len(app.Settings.HostIDs) == 0 || slices.Contains(app.Settings.HostIDs, host))
}

// appsFilesOwners includes retained sources until their move/removal cleanup ends.
func appsFilesOwners(app protocol.Application) []string {
	if len(appsStorages(app)) == 0 {
		return nil
	}
	var hosts []string
	if app.Settings.Copies == 1 && len(app.Settings.HostIDs) == 1 {
		hosts = append(hosts, app.Settings.HostIDs...)
	}
	if app.Move != nil {
		hosts = append(hosts, app.Move.From, app.Move.To)
		hosts = append(hosts, app.Move.HostIDs...)
	}
	return hosts
}

func appsFilesPushOwners(ctx context.Context, s *Store, m protocol.ClusterMembership, generation uint64, hosts []string) error {
	wanted := map[string]bool{}
	for _, h := range hosts {
		if h != "" && h != s.State.HostID {
			wanted[h] = true
		}
	}
	if len(wanted) == 0 {
		return nil
	}
	// Use the normal numbered/signed replica and page delivery, targeting only
	// storage owners. An unrelated silent member must not gate this application.
	replica, digest, err := numberClusterAuthorityReplicaForPush(ctx, s, clusterMaintenanceReplicaPushTimeout)
	if err != nil {
		return err
	}
	if replica.Membership.Generation != m.Generation || copyClusterApps(replica.Membership.Apps).Generation != generation {
		return errors.New("application authority changed before file fence")
	}
	signer, err := clusterCASigner(s)
	if err != nil {
		return err
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	if err := clusterAuthorityWritable(state); err != nil {
		return err
	}
	for _, member := range m.Members {
		if !wanted[member.HostID] {
			continue
		}
		delete(wanted, member.HostID)
		if member.Status != "ready" {
			return errors.New("application storage owner is not ready")
		}
		if err := pushClusterReplicaToMember(ctx, s, member, replica, digest, state.CAKeyPEM, signer, clusterMaintenanceReplicaPushTimeout); err != nil {
			return err
		}
	}
	if len(wanted) != 0 {
		return errors.New("application storage owner is not a member")
	}
	return nil
}

// Drain fresh barriers immediately before this application's effects. The
// persisted seals below handle old owners no longer present in the current record.
func appsFilesReconcileFence(ctx context.Context, s *Store, m protocol.ClusterMembership, a protocol.ClusterApps) error {
	// Earlier applications in this pass may have advanced the cluster counter.
	// Revalidate this application's exact record instead of stalling unrelated
	// progress behind a stale global generation.
	currentMembership, err := clusterEvacuationMaster(s)
	if err != nil {
		return err
	}
	current := copyClusterApps(currentMembership.Apps)
	if currentMembership.Generation != m.Generation || currentMembership.MasterHostID != s.State.HostID {
		return errors.New("application authority changed before file fence")
	}
	for _, expected := range a.Applications {
		found := false
		for _, app := range current.Applications {
			if app.ID == expected.ID && sameAppsJSON(app, expected) {
				found = true
				break
			}
		}
		if !found {
			return errors.New("application placement changed before file fence")
		}
	}
	for _, expected := range a.Removals {
		found := false
		for _, removal := range current.Removals {
			if sameAppsJSON(removal, expected) {
				found = true
				break
			}
		}
		if !found {
			return errors.New("application removal changed before file fence")
		}
	}
	a.Generation = current.Generation
	m = currentMembership
	hosts := map[string]bool{}
	for _, app := range a.Applications {
		for _, h := range appsFilesOwners(app) {
			hosts[h] = true
		}
	}
	for _, removal := range a.Removals {
		for _, h := range appsFilesOwners(removal.Application) {
			hosts[h] = true
		}
	}
	var owners []string
	for h := range hosts {
		owners = append(owners, h)
	}
	sort.Strings(owners)
	if err := appsFilesPushOwners(ctx, s, m, a.Generation, owners); err != nil {
		return err
	}
	for _, host := range owners {
		if host == "" || host == s.State.HostID {
			continue
		}
		if _, err := appFilesPeer(ctx, s, host, appFilesHostRequest{Fence: true, Generation: a.Generation, MembershipGeneration: m.Generation}); err != nil {
			return err
		}
	}
	return nil
}

// Seal every changed old owner before committing its replacement. The seal is
// durable member operation metadata: even a delayed request or a master restart
// cannot resurrect an old generation after placement/storage references disappear.
// A failed commit can safely retry the intended change at the same next generation.
func appsFilesSealChanges(ctx context.Context, s *Store, m protocol.ClusterMembership, before, next protocol.ClusterApps) error {
	var changed []protocol.Application
	for _, old := range before.Applications {
		if old.Moving() || old.Desired != protocol.AppStopped || old.Settings.Copies != 1 || len(old.Settings.HostIDs) != 1 || len(appsStorages(old)) == 0 {
			continue
		}
		same := false
		for _, app := range next.Applications {
			if app.ID == old.ID && sameAppsJSON(app, old) {
				same = true
				break
			}
		}
		if !same {
			changed = append(changed, old)
		}
	}
	// Removals already sealed their former application when entering this list.
	for _, app := range changed {
		owners := app.Settings.HostIDs
		if err := appsFilesPushOwners(ctx, s, m, before.Generation, owners); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, host := range owners {
			if host == "" || host == s.State.HostID || seen[host] {
				continue
			}
			seen[host] = true
			if _, err := appFilesPeer(ctx, s, host, appFilesHostRequest{Fence: true, Seal: true, AppID: app.ID, Generation: before.Generation, MembershipGeneration: m.Generation}); err != nil {
				return err
			}
		}
	}
	return nil
}

// A removed member cannot answer future generation barriers. Before revoking it,
// require application ownership/cleanup to have finished and drain old requests.
func appsFilesEjectRefusal(m protocol.ClusterMembership, host string) error {
	if m.Apps == nil {
		return nil
	}
	uses := func(app protocol.Application) bool {
		for _, h := range appsFilesOwners(app) {
			if h == host {
				return true
			}
		}
		return false
	}
	for _, app := range m.Apps.Applications {
		if uses(app) {
			return errors.New("move applications away and finish their data cleanup before ejecting this host")
		}
	}
	for _, removal := range m.Apps.Removals {
		if uses(removal.Application) {
			return errors.New("finish application removal before ejecting this host")
		}
	}
	return nil
}
