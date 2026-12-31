// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func (s *Service) startBackupSignIn(w http.ResponseWriter, r *http.Request) {
	var body protocol.BackupSignInRequest
	if !decode(w, r, &body) {
		return
	}
	if err := body.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	view, err := agent.StartBackupSignIn(ctx, a.store, body)
	replyBackupSignIn(w, http.StatusAccepted, view, err)
}

func (s *Service) completeBackupSignIn(w http.ResponseWriter, r *http.Request) {
	var body protocol.BackupSignInAnswer
	if !decode(w, r, &body) {
		return
	}
	if err := body.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if a := s.clusterAgent(w); a != nil {
		view, err := agent.CompleteBackupSignIn(a.store, r.PathValue("request_id"), body)
		replyBackupSignIn(w, http.StatusAccepted, view, err)
	}
}

func (s *Service) cancelBackupSignIn(w http.ResponseWriter, r *http.Request) {
	if a := s.clusterAgent(w); a != nil {
		view, err := agent.CancelBackupSignIn(a.store, r.PathValue("request_id"))
		replyBackupSignIn(w, http.StatusOK, view, err)
	}
}

func (s *Service) backupSignIn(w http.ResponseWriter, r *http.Request) {
	if a := s.clusterAgent(w); a != nil {
		view, err := agent.BackupSignInStatus(a.store, r.PathValue("request_id"))
		replyBackupSignIn(w, http.StatusOK, view, err)
	}
}

func replyBackupSignIn(w http.ResponseWriter, success int, view protocol.BackupSignIn, err error) {
	switch {
	case errors.Is(err, agent.ErrBackupSignInUnknown):
		fail(w, http.StatusNotFound, err.Error())
	case errors.Is(err, agent.ErrPeerAgentUnavailable):
		fail(w, http.StatusServiceUnavailable, "Nex Core is starting. Try again in a minute.")
	case err != nil:
		fail(w, http.StatusConflict, err.Error())
	default:
		reply(w, success, view)
	}
}
