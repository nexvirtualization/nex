// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func validRequestID(id string) bool {
	return clusterRequestID.MatchString(id)
}

// extendDeadlines relaxes the :9443 server's default 15s read / 30s write timeouts for slow
// relays, discovery, file operations, and streaming uploads.
func extendDeadlines(w http.ResponseWriter, read, write time.Duration) {
	rc := http.NewResponseController(w)
	now := time.Now()
	if read > 0 {
		_ = rc.SetReadDeadline(now.Add(read))
	} else if read < 0 {
		_ = rc.SetReadDeadline(time.Time{})
	}
	if write > 0 {
		_ = rc.SetWriteDeadline(now.Add(write))
	} else if write < 0 {
		_ = rc.SetWriteDeadline(time.Time{})
	}
}

// decodeLimit decodes one strict JSON object with a custom byte limit.
func decodeLimit(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		fail(w, http.StatusUnsupportedMediaType, "application/json required")
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "invalid JSON request")
		return false
	}
	if d.Decode(&struct{}{}) != io.EOF {
		fail(w, http.StatusBadRequest, "one JSON object required")
		return false
	}
	return true
}

// requireMaster verifies that this host has cluster identity and is currently the cluster master.
func (s *Service) requireMaster(w http.ResponseWriter) (*runningAgent, protocol.ClusterMembership, bool) {
	a := s.clusterAgent(w)
	if a == nil {
		return nil, protocol.ClusterMembership{}, false
	}
	membership, err := agent.Membership(a.store)
	if err != nil {
		fail(w, http.StatusConflict, "cluster membership is unavailable")
		return nil, protocol.ClusterMembership{}, false
	}
	if membership.MasterHostID != a.store.State.HostID {
		writeNotMasterConflict(w, membership)
		return nil, protocol.ClusterMembership{}, false
	}
	return a, membership, true
}

// queueMaster admits a cluster command on the local cluster master, returning 202 (or 200 on replay).
func (s *Service) queueMaster(w http.ResponseWriter, r *http.Request, cmd protocol.Command) {
	if _, _, ok := s.requireMaster(w); !ok {
		return
	}
	s.submitClusterCommand(w, r, cmd)
}

// queueHostCommand admits a command on hostID: locally when hostID is this host, or forwarded
// over mTLS to the cluster member when running on the cluster master.
func (s *Service) queueHostCommand(w http.ResponseWriter, r *http.Request, hostID string, cmd protocol.Command) {
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	if hostID == "" || hostID == a.store.State.HostID {
		s.submitClusterCommand(w, r, cmd)
		return
	}
	membership, err := agent.Membership(a.store)
	if err != nil || membership.MasterHostID != a.store.State.HostID {
		fail(w, http.StatusConflict, "only the cluster master can forward commands to another host")
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	op, replayed, status, err := agent.PeerForwardHostCommand(r.Context(), a.store, hostID, cmd)
	if err != nil {
		if status < 400 || status >= 600 {
			status = http.StatusBadGateway
		}
		fail(w, status, err.Error())
		return
	}
	if replayed {
		reply(w, http.StatusOK, op)
		return
	}
	reply(w, http.StatusAccepted, op)
}

// askMaster runs a synchronous master-only executor with extended write deadline and
// context.WithoutCancel so Core finishes cleanly even if the client disconnects.
func (s *Service) askMaster(w http.ResponseWriter, r *http.Request, timeout time.Duration, fn func(context.Context, *agent.Store) (any, error)) {
	a, _, ok := s.requireMaster(w)
	if !ok {
		return
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	extendDeadlines(w, 0, timeout+15*time.Second)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), timeout)
	defer cancel()
	out, err := fn(ctx, a.store)
	if err != nil {
		writeMasterAskError(w, err)
		return
	}
	reply(w, http.StatusOK, out)
}

func writeMasterAskError(w http.ResponseWriter, err error) {
	var httpErr interface {
		HTTPStatus() int
	}
	if errors.As(err, &httpErr) {
		fail(w, httpErr.HTTPStatus(), err.Error())
		return
	}
	switch {
	case errors.Is(err, agent.ErrClusterCommandInvalid), errors.Is(err, agent.ErrBackupInvalid):
		fail(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, agent.ErrClusterCommandNotFound), errors.Is(err, agent.ErrBackupNotFound):
		fail(w, http.StatusNotFound, err.Error())
	case errors.Is(err, agent.ErrClusterCommandConflict), errors.Is(err, agent.ErrBackupConflict):
		fail(w, http.StatusConflict, err.Error())
	default:
		fail(w, http.StatusConflict, err.Error())
	}
}

// derivedResourceID deterministically derives a canonical lowercase UUID from a scope prefix
// and request_id so retries of creation requests produce identical resource IDs.
func derivedResourceID(scope, requestID string) string {
	sum := sha256.Sum256([]byte("nex-local-id:" + scope + ":" + requestID))
	sum[6] = (sum[6] & 0x0f) | 0x40
	sum[8] = (sum[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(sum[0:4]),
		hex.EncodeToString(sum[4:6]),
		hex.EncodeToString(sum[6:8]),
		hex.EncodeToString(sum[8:10]),
		hex.EncodeToString(sum[10:16]),
	)
}
