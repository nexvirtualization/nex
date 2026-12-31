// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterAppsPath = "/api/v1/cluster/apps/"

// clusterAppsHostTimeout bounds one host request: starting Docker and joining the swarm take
// seconds; only a silent host reaches it.
const clusterAppsHostTimeout = time.Minute

// appsVolumeCopyLimit bounds one volume's copy between hosts; appsVolumeStall ends a copy in which
// no data moved for that long, so a silent host never holds a move for hours.
var (
	appsVolumeCopyLimit = 6 * time.Hour
	appsVolumeStall     = 2 * time.Minute
)

// appsVolumeSumTrailer carries the sum a host computed of the volume archive it sent, and
// appsVolumeTreeTrailer the sum of the volume itself, for a delta read that compared contents.
const (
	appsVolumeSumTrailer  = "Nex-Volume-Sha256"
	appsVolumeTreeTrailer = "Nex-Volume-Tree"
)

// appsPeer is the peer client of one member and its origin.
func appsPeer(s *Store, hostID string) (*http.Client, string, error) {
	membership, err := Membership(s)
	if err != nil {
		return nil, "", err
	}
	member, ok := clusterMemberByID(membership, hostID)
	if !ok || member.PeerOrigin == "" {
		return nil, "", errors.New("host " + hostID + " has no peer address")
	}
	client, err := ClusterMemberPeerClient(s, member.PeerOrigin, hostID)
	if err != nil {
		return nil, "", err
	}
	client.Timeout = 0
	return client, strings.TrimRight(member.PeerOrigin, "/"), nil
}

func appsPeerRefusal(hostID string, response *http.Response) error {
	message, _ := io.ReadAll(io.LimitReader(response.Body, 512))
	return fmt.Errorf("host %s answered HTTP %d: %s", hostID, response.StatusCode, strings.TrimSpace(string(message)))
}

// clusterAppsPeerCall asks a member to bring its Docker to the cluster's applications.
func clusterAppsPeerCall(ctx context.Context, s *Store, hostID string, req protocol.AppsHostRequest, out *protocol.AppsHostEngine) error {
	client, origin, err := appsPeer(s, hostID)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, clusterAppsHostTimeout)
	defer cancel()
	payload, err := json.Marshal(req)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+clusterAppsPath+"host", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return appsPeerRefusal(hostID, response)
	}
	return json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(out)
}

// appsCopyVolume copies one application volume from one host to another for a move. Only the master
// may call the other hosts, so the stream passes through it, and it checks that the new host
// received exactly what the old one sent. done, when given, counts the file bytes relayed. Tests
// replace it.
var appsCopyVolume = func(ctx context.Context, s *Store, from, to, volume string, done *atomic.Int64) error {
	return appsRelayVolume(ctx, s, from, to, volume, nil, done)
}

// appsCopyVolumeDelta brings one volume on the new host up to date with the old host's, sending
// only the files that list, the new host's entries, does not already hold by the comparison
// compare. live reads a volume still in use. done counts the file bytes relayed and the size of
// each file kept. Tests replace it.
var appsCopyVolumeDelta = func(ctx context.Context, s *Store, from, to, volume, compare string, list []protocol.AppVolumeEntry, live bool, done *atomic.Int64) error {
	return appsRelayVolume(ctx, s, from, to, volume, &protocol.AppVolumeDeltaRequest{Volume: volume, Compare: compare, Live: live, List: list}, done)
}

// appsRelayVolume copies one volume through the master, whole or, with delta, as a delta copy, and
// counts its files in done when given. A delta copy that compared contents must also leave both
// hosts with the same folder.
func appsRelayVolume(ctx context.Context, s *Store, from, to, volume string, delta *protocol.AppVolumeDeltaRequest, done *atomic.Int64) error {
	ctx, cancel := context.WithTimeout(ctx, appsVolumeCopyLimit)
	defer cancel()
	// The new host first clears what an earlier copy left, so the first read may come late.
	stall := time.AfterFunc(5*appsVolumeStall, cancel)
	defer stall.Stop()
	source, sent, err := appsVolumeSource(ctx, s, from, volume, delta)
	if err != nil {
		return err
	}
	defer source.Close()
	relayed := sha256.New()
	var archive io.Reader = io.TeeReader(activeReader{source, func() { stall.Reset(appsVolumeStall) }}, relayed)
	if done != nil {
		counter, counted := appsCountFiles(done)
		defer counted()
		archive = io.TeeReader(archive, counter)
	}
	got, err := appsVolumeTarget(ctx, s, to, volume, delta != nil, archive)
	if err != nil {
		return err
	}
	read := sent()
	if want := hex.EncodeToString(relayed.Sum(nil)); got.SHA256 != want || read.SHA256 != want {
		return fmt.Errorf("the copy on host %s does not match what host %s sent", to, from)
	}
	if delta != nil && delta.Compare == protocol.AppVolumeCompareContent && read.Tree != got.Tree {
		return fmt.Errorf("the copy on host %s does not match host %s", to, from)
	}
	return nil
}

// appsCountFiles reads the archive written to the writer it returns and adds to done what passes of
// each file's contents, and the whole size of each file the new host keeps. The function it returns
// ends the archive and returns once all of it is counted.
func appsCountFiles(done *atomic.Int64) (io.Writer, func()) {
	r, w := io.Pipe()
	counted := make(chan struct{})
	go func() {
		defer close(counted)
		tr := tar.NewReader(r)
		buf := make([]byte, 32<<10)
		for {
			header, err := tr.Next()
			if err != nil {
				break
			}
			if header.PAXRecords["NEX.keep"] == "1" {
				size, _ := strconv.ParseInt(header.PAXRecords["NEX.size"], 10, 64)
				done.Add(size)
			}
			for err == nil {
				var n int
				n, err = tr.Read(buf)
				done.Add(int64(n))
			}
		}
		// The archive's padding, or a stream that is no archive, only passes through.
		_, _ = io.Copy(io.Discard, r)
	}()
	return w, func() {
		w.Close()
		<-counted
	}
}

// activeReader calls active before each read, to push a stall deadline back while data moves.
type activeReader struct {
	r      io.Reader
	active func()
}

func (a activeReader) Read(p []byte) (int, error) {
	a.active()
	return a.r.Read(p)
}

// peerBody closes a member's answer and the client that asked for it.
type peerBody struct {
	io.ReadCloser
	client *http.Client
}

func (b peerBody) Close() error {
	err := b.ReadCloser.Close()
	b.client.CloseIdleConnections()
	return err
}

// appsPeerSend sends a member the request route makes for its origin. A 200 answer is returned for
// the caller to close, which also closes the client; any other is the member's refusal, a 409 with
// Retry-After is ErrAppVolumeBusy and a 422 is ErrAppVolumeTooManyFiles.
func appsPeerSend(s *Store, hostID string, route func(origin string) (*http.Request, error)) (*http.Response, error) {
	client, origin, err := appsPeer(s, hostID)
	if err != nil {
		return nil, err
	}
	request, err := route(origin)
	if err == nil {
		// Every POST of these routes carries JSON.
		if request.Method == http.MethodPost {
			request.Header.Set("Content-Type", "application/json")
		}
		var response *http.Response
		if response, err = client.Do(request); err == nil {
			if response.StatusCode == http.StatusOK {
				response.Body = peerBody{response.Body, client}
				return response, nil
			}
			switch {
			case response.StatusCode == http.StatusConflict && response.Header.Get("Retry-After") != "":
				err = vmhost.ErrAppVolumeBusy
			case response.StatusCode == http.StatusUnprocessableEntity:
				err = vmhost.ErrAppVolumeTooManyFiles
			default:
				err = appsPeerRefusal(hostID, response)
			}
			response.Body.Close()
		}
	}
	client.CloseIdleConnections()
	return nil, err
}

// appsVolumeSource opens one volume's archive on a host, whole or as a delta read: this one's
// directly, a member's over the peer API. sent is what the host reported of it, known once the
// archive was read to its end.
func appsVolumeSource(ctx context.Context, s *Store, hostID, volume string, delta *protocol.AppVolumeDeltaRequest) (io.ReadCloser, func() protocol.AppVolumeCopy, error) {
	if hostID == s.State.HostID {
		r, w := io.Pipe()
		sent := make(chan protocol.AppVolumeCopy, 1)
		go func() {
			var result protocol.AppVolumeCopy
			var err error
			if delta == nil {
				result, err = vmhost.ReadAppVolume(ctx, volume, w)
			} else {
				result, err = vmhost.ReadAppVolumeDelta(ctx, *delta, w)
			}
			if err != nil {
				result = protocol.AppVolumeCopy{}
			}
			sent <- result
			w.CloseWithError(err)
		}()
		return r, func() protocol.AppVolumeCopy { return <-sent }, nil
	}
	response, err := appsPeerSend(s, hostID, func(origin string) (*http.Request, error) {
		if delta == nil {
			return http.NewRequestWithContext(ctx, http.MethodGet, origin+clusterAppsPath+"volume?name="+url.QueryEscape(volume), nil)
		}
		payload, err := json.Marshal(delta)
		if err != nil {
			return nil, err
		}
		return http.NewRequestWithContext(ctx, http.MethodPost, origin+clusterAppsPath+"volume/delta-read", bytes.NewReader(payload))
	})
	if err != nil {
		return nil, nil, err
	}
	return response.Body, func() protocol.AppVolumeCopy {
		return protocol.AppVolumeCopy{SHA256: response.Trailer.Get(appsVolumeSumTrailer), Tree: response.Trailer.Get(appsVolumeTreeTrailer)}
	}, nil
}

// appsVolumeTarget writes one volume's archive on a host, whole or as a delta write: this one's
// directly, a member's over the peer API.
func appsVolumeTarget(ctx context.Context, s *Store, hostID, volume string, delta bool, archive io.Reader) (protocol.AppVolumeCopy, error) {
	var got protocol.AppVolumeCopy
	if hostID == s.State.HostID {
		if delta {
			return vmhost.WriteAppVolumeDelta(ctx, volume, archive)
		}
		return vmhost.WriteAppVolume(ctx, volume, archive)
	}
	response, err := appsPeerSend(s, hostID, func(origin string) (*http.Request, error) {
		var request *http.Request
		var err error
		if delta {
			request, err = http.NewRequestWithContext(ctx, http.MethodPut, origin+clusterAppsPath+"volume/delta-write?name="+url.QueryEscape(volume), nil)
		} else {
			request, err = http.NewRequestWithContext(ctx, http.MethodPut, origin+clusterAppsPath+"volume?name="+url.QueryEscape(volume), nil)
		}
		if err == nil {
			// Streamed, of a length known only at its end.
			request.Body = io.NopCloser(archive)
			request.Header.Set("Content-Type", "application/x-tar")
		}
		return request, err
	})
	if err != nil {
		return got, err
	}
	defer response.Body.Close()
	return got, json.NewDecoder(io.LimitReader(response.Body, 1<<12)).Decode(&got)
}

// appsListVolume lists one volume on a host, with each file's SHA-256 when hashes is set: this
// one's directly, a member's over the peer API. Tests replace it.
var appsListVolume = func(ctx context.Context, s *Store, host, volume string, hashes bool) ([]protocol.AppVolumeEntry, error) {
	if host == s.State.HostID {
		return vmhost.ListAppVolume(ctx, volume, hashes)
	}
	ctx, cancel := context.WithTimeout(ctx, appsVolumeCopyLimit)
	defer cancel()
	response, err := appsPeerSend(s, host, func(origin string) (*http.Request, error) {
		payload, err := json.Marshal(protocol.AppVolumeListRequest{Volume: volume, Hashes: hashes})
		if err != nil {
			return nil, err
		}
		return http.NewRequestWithContext(ctx, http.MethodPost, origin+clusterAppsPath+"volume/list", bytes.NewReader(payload))
	})
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	// The member caps the entries; the headroom is for the JSON around them.
	limit := vmhost.AppVolumeListLimit + 64<<10
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, vmhost.ErrAppVolumeTooManyFiles
	}
	var list protocol.AppVolumeList
	if err = json.Unmarshal(body, &list); err != nil {
		return nil, err
	}
	return list.Entries, nil
}

// appsPullImages has a host pull images ahead of an application moving to it, within ctx. An image
// from a registry that needs a sign-in is left out: its sign-in reaches other hosts only through
// Swarm, so it pulls when the application starts. Tests replace it.
var appsPullImages = func(ctx context.Context, s *Store, host string, images []string) error {
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	registries := appsRegistries(membership)
	images = slices.DeleteFunc(slices.Clone(images), func(image string) bool { return appsRegistryAuth(registries, image) != "" })
	if host == s.State.HostID {
		return vmhost.PullAppImages(ctx, images)
	}
	response, err := appsPeerSend(s, host, func(origin string) (*http.Request, error) {
		payload, err := json.Marshal(protocol.AppsPullRequest{Images: images})
		if err != nil {
			return nil, err
		}
		return http.NewRequestWithContext(ctx, http.MethodPost, origin+clusterAppsPath+"pull", bytes.NewReader(payload))
	})
	if err == nil {
		response.Body.Close()
	}
	return err
}

// appsMovePrecopyReady reports whether hosts, or every member not ejected when none are named,
// answer, so a move may copy while the application runs. Tests replace it.
var appsMovePrecopyReady = func(ctx context.Context, s *Store, membership protocol.ClusterMembership, hosts ...string) bool {
	if len(hosts) == 0 {
		for _, m := range membership.Members {
			if m.Status != "ejected" {
				hosts = append(hosts, m.HostID)
			}
		}
	}
	for _, id := range hosts {
		// The master runs this code.
		if id == s.State.HostID {
			continue
		}
		m, ok := clusterMemberByID(membership, id)
		if !ok {
			return false
		}
		if !appsMemberReachable(ctx, s, m) {
			return false
		}
	}
	return true
}

// ClusterAppsHandler is mounted by ClusterPeerHandler. It serves only the current cluster master.
func ClusterAppsHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterMaster(s, r); err != nil {
			http.Error(w, "cluster master rejected", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == clusterAppsPath+"hardware":
			serveAppHardwarePeer(s, w, r)
		case r.Method == http.MethodPost && r.URL.Path == clusterAppsPath+"files":
			serveAppFilesPeer(s, w, r)
		case r.Method == http.MethodPost && r.URL.Path == clusterAppsPath+"measure":
			// The sizes of folders this host keeps, for the backup job editor.
			var sources []vmhost.AppFolderSource
			decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
			if decoder.Decode(&sources) != nil || len(sources) > 128 {
				http.Error(w, "invalid folder sizes request", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(measureAppFolders(r.Context(), sources))
		case (r.Method == http.MethodPost || r.Method == http.MethodPut) && r.URL.Path == clusterAppsPath+"folder":
			serveAppRestorePeer(w, r)
		case r.Method == http.MethodPost && r.URL.Path == clusterAppsPath+"host":
			decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
			var req protocol.AppsHostRequest
			if decoder.Decode(&req) != nil {
				http.Error(w, "invalid applications host request", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			engine := vmhost.EnsureAppsHost(r.Context(), req)
			engine.Usage = s.localStackUsage()
			_ = json.NewEncoder(w).Encode(engine)
		case r.Method == http.MethodPost && r.URL.Path == clusterAppsPath+"volume/list":
			// A hashed list reads every file, so it may take as long as a copy.
			extendDiskTransferDeadlines(w, appsVolumeCopyLimit)
			var req protocol.AppVolumeListRequest
			decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
			if decoder.Decode(&req) != nil {
				http.Error(w, "invalid volume list request", http.StatusBadRequest)
				return
			}
			entries, err := vmhost.ListAppVolume(r.Context(), req.Volume, req.Hashes)
			if err != nil {
				appsVolumeRefusal(w, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.AppVolumeList{Entries: entries})
		case r.Method == http.MethodPost && r.URL.Path == clusterAppsPath+"volume/delta-read":
			// Like the volume GET below, as a delta against the new host's list.
			extendDiskTransferDeadlines(w, appsVolumeCopyLimit)
			var req protocol.AppVolumeDeltaRequest
			decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, vmhost.AppVolumeListLimit+1<<20))
			if decoder.Decode(&req) != nil {
				http.Error(w, "invalid volume delta request", http.StatusBadRequest)
				return
			}
			w.Header().Set("Trailer", appsVolumeSumTrailer+", "+appsVolumeTreeTrailer)
			w.Header().Set("Content-Type", "application/x-tar")
			out := &appsVolumeOut{ResponseWriter: w}
			sent, err := vmhost.ReadAppVolumeDelta(r.Context(), req, out)
			switch {
			case err == nil:
				w.Header().Set(appsVolumeSumTrailer, sent.SHA256)
				w.Header().Set(appsVolumeTreeTrailer, sent.Tree)
			case !out.started:
				// Nothing went out yet, so the master can still be told why, and retry a busy volume.
				w.Header().Del("Trailer")
				appsVolumeRefusal(w, err)
			}
		case r.Method == http.MethodPost && r.URL.Path == clusterAppsPath+"pull":
			// The master bounds the pull; it ends when the master stops waiting.
			extendDiskTransferDeadlines(w, appsVolumeCopyLimit)
			var req protocol.AppsPullRequest
			decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
			if decoder.Decode(&req) != nil || len(req.Images) > 128 {
				http.Error(w, "invalid image pull request", http.StatusBadRequest)
				return
			}
			if err := vmhost.PullAppImages(r.Context(), req.Images); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "{}\n")
		case r.Method == http.MethodGet && r.URL.Path == clusterAppsPath+"volume":
			// A moving application's volume, as an archive. The sum follows as a trailer; without
			// it the master knows the archive is incomplete.
			extendDiskTransferDeadlines(w, appsVolumeCopyLimit)
			w.Header().Set("Trailer", appsVolumeSumTrailer)
			w.Header().Set("Content-Type", "application/x-tar")
			if sent, err := vmhost.ReadAppVolume(r.Context(), r.URL.Query().Get("name"), w); err == nil {
				w.Header().Set(appsVolumeSumTrailer, sent.SHA256)
			}
		case r.Method == http.MethodPut && (r.URL.Path == clusterAppsPath+"volume" || r.URL.Path == clusterAppsPath+"volume/delta-write"):
			extendDiskTransferDeadlines(w, appsVolumeCopyLimit)
			write := vmhost.WriteAppVolume
			if r.URL.Path == clusterAppsPath+"volume/delta-write" {
				write = vmhost.WriteAppVolumeDelta
			}
			// A master that went silent must not keep the volume: each read waits at most appsVolumeStall.
			rc := http.NewResponseController(w)
			body := activeReader{r.Body, func() { _ = rc.SetReadDeadline(time.Now().Add(appsVolumeStall)) }}
			got, err := write(r.Context(), r.URL.Query().Get("name"), body)
			if err != nil {
				appsVolumeRefusal(w, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(got)
		default:
			http.NotFound(w, r)
		}
	})
}

// appsVolumeRefusal answers a volume call that failed; one that only waits for an earlier copy to
// finish may be retried, and a volume with too many files to list is copied whole instead.
func appsVolumeRefusal(w http.ResponseWriter, err error) {
	status := http.StatusConflict
	switch {
	case errors.Is(err, vmhost.ErrAppVolumeBusy):
		w.Header().Set("Retry-After", "1")
	case errors.Is(err, vmhost.ErrAppVolumeTooManyFiles):
		status = http.StatusUnprocessableEntity
	}
	http.Error(w, err.Error(), status)
}

// appsVolumeOut notes whether a volume archive began to go out, and flushes as the response does.
type appsVolumeOut struct {
	http.ResponseWriter
	started bool
}

func (o *appsVolumeOut) Write(p []byte) (int, error) {
	o.started = true
	return o.ResponseWriter.Write(p)
}

func (o *appsVolumeOut) Flush() {
	_ = http.NewResponseController(o.ResponseWriter).Flush()
}
