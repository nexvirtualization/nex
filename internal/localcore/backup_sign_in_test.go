// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

const localSignIns = "/api/local/v1/cluster/backup-sign-ins"

func TestLocalBackupSignIn(t *testing.T) {
	svc, a, _ := openParityMaster(t)
	request := protocol.BackupSignInRequest{RequestID: "sign-in-1", RegistrationRequestID: "register-1", RepositoryID: "repo-1",
		ClientID: "123456789012-example.apps.googleusercontent.com", ClientSecret: "fake-client-secret"}
	send := func(method, path string, body any, want int) (view protocol.BackupSignIn) {
		t.Helper()
		w := doJSON(t, svc, rootReq(method, localSignIns+path, body))
		if w.Code != want {
			t.Fatalf("%s %s: HTTP %d %s, want %d", method, path, w.Code, w.Body, want)
		}
		if want < 300 {
			if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
				t.Fatal(err)
			}
		}
		return view
	}
	for _, route := range [][2]string{{"POST", ""}, {"GET", "/sign-in-1"}, {"POST", "/sign-in-1/complete"}, {"POST", "/sign-in-1/cancel"}} {
		if w := callLocal(svc, route[0], localSignIns+route[1], map[string]string{}, "", "", "https://core.test"); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without a session: HTTP %d", route[0], route[1], w.Code)
		}
	}
	send("POST", "", request, http.StatusServiceUnavailable) // Core's own loop holds the sign-ins

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- agent.Run(ctx, a.store, agent.RunConfig{Heartbeat: time.Hour, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond})
	}()
	defer func() {
		cancel()
		<-done
	}()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := agent.BackupSignInStatus(a.store, "none"); err == agent.ErrBackupSignInUnknown {
			break
		} else if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	view := send("POST", "", request, http.StatusAccepted)
	page, err := url.Parse(view.SignInURL)
	if err != nil || view.Status != protocol.BackupSignInPending || page.Query().Get("redirect_uri") != protocol.GoogleReturnURL {
		t.Fatalf("%+v", view)
	}
	if again := send("POST", "", request, http.StatusAccepted); again.SignInURL != view.SignInURL {
		t.Fatal("a repeated start opened another sign-in")
	}
	if status := send("GET", "/sign-in-1", nil, http.StatusOK); status.SignInURL != view.SignInURL {
		t.Fatalf("status %+v", status)
	}
	unmatched := request
	unmatched.ClientSecret = ""
	send("POST", "", unmatched, http.StatusBadRequest)
	send("POST", "/sign-in-1/complete", protocol.BackupSignInAnswer{Code: "4/fake-code"}, http.StatusBadRequest)
	send("POST", "/sign-in-1/complete", protocol.BackupSignInAnswer{Code: "4/fake-code", State: "fake-wrong-state"}, http.StatusConflict)
	refused := protocol.BackupSignInAnswer{Error: "access_denied", State: page.Query().Get("state")}
	send("POST", "/sign-in-1/complete", refused, http.StatusAccepted)
	send("POST", "/unknown/complete", refused, http.StatusNotFound)
	send("GET", "/unknown", nil, http.StatusNotFound)
	send("POST", "/unknown/cancel", nil, http.StatusNotFound)

	request.RequestID = "sign-in-2"
	send("POST", "", request, http.StatusAccepted)
	if view := send("POST", "/sign-in-2/cancel", nil, http.StatusOK); view.Status != protocol.BackupSignInCancelled {
		t.Fatalf("%+v", view)
	}
}

func TestLocalDriveRegistrationAfterSignIn(t *testing.T) {
	s, _ := testService(t)
	requests := backupIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	const path = "/api/local/v1/cluster/backup-repositories"
	body := map[string]any{
		"operation_id": "register-1",
		"repository": map[string]any{
			"id": "repo-1", "name": "Drive", "site_name": "Site", "kind": "gdrive",
			"credential_ref": "receipt-1",
			"gdrive_source":  map[string]string{"account_id": "account-1", "folder_id": "folder-1", "folder_name": "Nex Backups"},
		},
	}
	go func() {
		select {
		case <-t.Context().Done():
		case req := <-requests:
			cmd := req.Command
			repo := cmd.BackupRepository
			if cmd.OperationID != "register-1" || repo == nil || repo.CredentialRef != "receipt-1" ||
				repo.GDriveSource == nil || repo.GDriveSource.FolderID != "folder-1" {
				req.Reply <- agent.BackupResponse{Err: agent.ErrBackupInvalid}
				return
			}
			req.Reply <- agent.BackupResponse{Result: &protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"}, Repository: repo}
		}
	}()
	if w := callLocal(s, http.MethodPost, path, body, cookie, csrf, "https://core.test"); w.Code != http.StatusOK {
		t.Fatalf("registration: %d %s", w.Code, w.Body)
	}
}
