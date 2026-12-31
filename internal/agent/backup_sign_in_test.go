// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const (
	testGoogleApp      = "123456789012-example.apps.googleusercontent.com"
	testOtherGoogleApp = "210987654321-another.apps.googleusercontent.com"
)

type signInLab struct {
	*testing.T
	s       *Store
	fake    *fakeDrive
	r       *backupSignIns
	stop    func()
	reports chan struct{}
}

func newSignInLab(t *testing.T) *signInLab {
	t.Helper()
	l := &signInLab{T: t, s: seedBackupMaster(t), fake: newFakeDrive(t), reports: make(chan struct{}, 1)}
	checkStorageWithoutRun(t, l.s)
	fastDrivePoll(t)
	l.open()
	t.Cleanup(func() { l.stop() })
	return l
}

func fastDrivePoll(t *testing.T) {
	previous := backupSignInDrivePoll
	backupSignInDrivePoll = 5 * time.Millisecond
	t.Cleanup(func() { backupSignInDrivePoll = previous })
}

// open is Core starting: it holds no sign-ins.
func (l *signInLab) open() { l.r, l.stop = startBackupSignIns(context.Background(), l.s, l.reports) }

func signInRequest(name string) protocol.BackupSignInRequest {
	return protocol.BackupSignInRequest{RequestID: "sign-in-" + name, RegistrationRequestID: "register-" + name, RepositoryID: "repo-" + name,
		ClientID: testGoogleApp, ClientSecret: fakeDriveSecret}
}

func (l *signInLab) start(request protocol.BackupSignInRequest) protocol.BackupSignIn {
	l.Helper()
	view, err := StartBackupSignIn(l.Context(), l.s, request)
	if err != nil {
		l.Fatal(err)
	}
	return view
}

func (l *signInLab) complete(id string, answer protocol.BackupSignInAnswer) {
	l.Helper()
	if _, err := CompleteBackupSignIn(l.s, id, answer); err != nil {
		l.Fatal(err)
	}
}

// until waits for a sign-in to reach a status. An ended one never does.
func (l *signInLab) until(id, status string) protocol.BackupSignIn {
	l.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(2 * time.Millisecond) {
		view, err := BackupSignInStatus(l.s, id)
		if err != nil {
			l.Fatal(err)
		}
		if view.Status == status {
			return view
		}
		if view.Status != protocol.BackupSignInPending && view.Status != protocol.BackupSignInDriveOff || time.Now().After(deadline) {
			l.Fatalf("waiting for %s: %+v", status, view)
		}
	}
}

// signIn starts, approves as account and waits for a status.
func (l *signInLab) signIn(request protocol.BackupSignInRequest, account, status string) protocol.BackupSignIn {
	l.Helper()
	l.complete(request.RequestID, l.fake.approve(l.T, l.start(request).SignInURL, account))
	return l.until(request.RequestID, status)
}

func (l *signInLab) nexFolder(account, name string, sharedWith ...string) string {
	return l.fake.add(account, driveFile{Name: name, MimeType: driveFolderType, Properties: map[string]string{driveRootProperty: "1"}}, nil, sharedWith...).ID
}

func (l *signInLab) receipts() []protocol.StorageCredentialReceipt {
	l.Helper()
	receipts, err := BackupCredentialReceipts(l.s)
	if err != nil {
		l.Fatal(err)
	}
	return receipts
}

// stored is whether the sign-in's credential can still be used.
func (l *signInLab) stored(requestID string) bool {
	l.Helper()
	return slices.ContainsFunc(l.receipts(), func(r protocol.StorageCredentialReceipt) bool { return r.RequestID == requestID && r.Status == "ready" })
}

func (l *signInLab) registerRepository(request protocol.BackupSignInRequest, view protocol.BackupSignIn) protocol.BackupRepository {
	l.Helper()
	identity := gdriveIdentity(view.Source.AccountID, view.Source.FolderID)
	repo := protocol.BackupRepository{ID: request.RepositoryID, ClusterID: l.s.State.ClusterID, Name: "Drive", Kind: protocol.BackupRepoKindGDrive,
		CredentialRef: view.Receipt, GDriveSource: view.Source, RemoteIdentity: &identity}
	backupSaveRepos(l.T, l.s, repo)
	return repo
}

func (l *signInLab) queue(operationID, status string) {
	l.s.State.Journal[operationID] = JournalEntry{Command: &protocol.Command{OperationID: operationID, Kind: "backup-repository-register"}, Status: status}
}

func TestSignInSavesOneSealedCredential(t *testing.T) {
	l := newSignInLab(t)
	folder := l.nexFolder("account-1", "Nex Backups")
	request := signInRequest("1")
	view := l.signIn(request, "account-1", protocol.BackupSignInDone)
	want := protocol.BackupGDriveSource{AccountID: "account-1", AccountEmail: "account-1@example.com", FolderID: folder, FolderName: "Nex Backups"}
	if view.Source == nil || *view.Source != want {
		t.Fatalf("source %+v", view.Source)
	}
	receipts := l.receipts()
	// The registration sends the sign-in's request_id as credential_request_id.
	if len(receipts) != 1 || receipts[0].Receipt != view.Receipt || receipts[0].RequestID != request.RequestID || receipts[0].RepositoryID != request.RepositoryID ||
		receipts[0].RegistrationRequestID != "backup-credential:gdrive:"+request.RegistrationRequestID {
		t.Fatalf("receipts %+v", receipts)
	}
	repo := protocol.BackupRepository{ID: request.RepositoryID, ClusterID: l.s.State.ClusterID, Kind: protocol.BackupRepoKindGDrive, CredentialRef: view.Receipt, GDriveSource: view.Source}
	stored, err := ResolveBackupCredentialForRegistration(l.s, repo, request.RegistrationRequestID)
	var credential driveCredential
	if err != nil || stored.Username != "account-1" || json.Unmarshal([]byte(stored.Secret), &credential) != nil ||
		credential.Type != "authorized_user" || credential.ClientID != testGoogleApp || credential.ClientSecret != fakeDriveSecret || credential.RefreshToken == "" {
		t.Fatalf("stored credential for %q, %v", stored.Username, err)
	}
}

func TestSignInRepeatedStartIsTheSameSignIn(t *testing.T) {
	l := newSignInLab(t)
	first := l.start(signInRequest("1"))
	if again := l.start(signInRequest("1")); again.SignInURL != first.SignInURL {
		t.Fatalf("a repeated start opened another sign-in: %+v", again)
	}
	other := signInRequest("1")
	other.RepositoryID = "repo-2"
	if _, err := StartBackupSignIn(t.Context(), l.s, other); err == nil {
		t.Fatal("one request ID started two sign-ins")
	}
}

// Only the registration may change under one request ID, before and after the sign-in is finished.
func TestSignInRefusesAnotherQuestionUnderOneRequestID(t *testing.T) {
	l := newSignInLab(t)
	l.nexFolder("account-1", "Nex Backups")
	l.nexFolder("account-1", "Second")
	changes := map[string]func(*protocol.BackupSignInRequest){
		"folder":     func(r *protocol.BackupSignInRequest) { r.FolderName = "Second" },
		"app":        func(r *protocol.BackupSignInRequest) { r.ClientID = testOtherGoogleApp },
		"secret":     func(r *protocol.BackupSignInRequest) { r.ClientSecret = "fake-other-secret" },
		"repository": func(r *protocol.BackupSignInRequest) { r.RepositoryID = "repo-2" },
	}
	refused := func(when string) {
		for name, change := range changes {
			for _, registration := range []string{"register-1", "register-retry"} {
				request := signInRequest("1")
				request.RegistrationRequestID = registration
				change(&request)
				if view, err := StartBackupSignIn(t.Context(), l.s, request); err == nil || !strings.Contains(err.Error(), "belongs to another sign-in") {
					t.Errorf("%s, another %s for %s: %+v, %v", when, name, registration, view, err)
				}
			}
		}
	}
	answer := l.fake.approve(t, l.start(signInRequest("1")).SignInURL, "account-1")
	refused("waiting")
	l.complete("sign-in-1", answer)
	done := l.until("sign-in-1", protocol.BackupSignInDone)
	refused("done")
	// Without the app's file, which a client does not keep, the sign-in keeps its app.
	retry := signInRequest("1")
	retry.RegistrationRequestID, retry.ClientID, retry.ClientSecret = "register-retry", "", ""
	if view := l.start(retry); view.Receipt != done.Receipt {
		t.Fatalf("%+v", view)
	}
}

// Two starts can both find the request ID unused. The one that comes second gets the first one's sign-in
// only when it asks the same.
func TestSignInRacingStartsGetOneAnswer(t *testing.T) {
	for name, change := range map[string]func(*protocol.BackupSignInRequest){
		"same":         func(*protocol.BackupSignInRequest) {},
		"folder":       func(r *protocol.BackupSignInRequest) { r.FolderName = "Second" },
		"registration": func(r *protocol.BackupSignInRequest) { r.RegistrationRequestID = "register-2" },
	} {
		t.Run(name, func(t *testing.T) {
			l := newSignInLab(t)
			first, second := signInRequest("1"), signInRequest("1")
			change(&second)
			var won protocol.BackupSignIn
			now, raced := driveEnv.now, false
			// The clock is read, without the lock, between the look for the request ID and the save.
			driveEnv.now = func() time.Time {
				if !raced && l.r.mu.TryLock() {
					l.r.mu.Unlock()
					raced = true
					won = l.start(first)
				}
				return now()
			}
			view, err := StartBackupSignIn(t.Context(), l.s, second)
			switch {
			case !raced:
				t.Fatal("the starts did not race")
			case name == "same" && (err != nil || view.SignInURL != won.SignInURL):
				t.Fatalf("a repeated start: %+v, %v", view, err)
			case name != "same" && !errors.Is(err, errSignInOtherRequest):
				t.Fatalf("another question got %+v, %v", view, err)
			}
		})
	}
}

// A host moved to another cluster while the operator was at Google can read its records; its storage is fine.
func TestSignInTellsThatTheClusterChanged(t *testing.T) {
	l := newSignInLab(t)
	l.signIn(signInRequest("1"), "account-1", protocol.BackupSignInNeedsFolder)
	state, err := loadClusterPeer(l.s)
	if err != nil {
		t.Fatal(err)
	}
	state.Membership.ClusterID = "cluster-2"
	if err := saveClusterPeer(l.s, state); err != nil {
		t.Fatal(err)
	}
	l.complete("sign-in-1", protocol.BackupSignInAnswer{CreateFolder: true})
	view := l.until("sign-in-1", protocol.BackupSignInFailed)
	if view.ErrorCode != "cluster_changed" || view.Error != errSignInCluster.text || len(l.receipts()) != 0 {
		t.Fatalf("%+v", view)
	}
	if _, err := StartBackupSignIn(t.Context(), l.s, signInRequest("2")); !errors.Is(err, errSignInCluster) {
		t.Fatal(err)
	}
}

// Frozen settings, as while a master change is prepared, are not yet another master.
func TestSignInTellsWhyItCannotSave(t *testing.T) {
	l := newSignInLab(t)
	l.signIn(signInRequest("1"), "account-1", protocol.BackupSignInNeedsFolder)
	state, err := loadClusterPeer(l.s)
	if err != nil {
		t.Fatal(err)
	}
	state.Transfer = &clusterTransferRecord{Frozen: true}
	if err := saveClusterPeer(l.s, state); err != nil {
		t.Fatal(err)
	}
	l.complete("sign-in-1", protocol.BackupSignInAnswer{CreateFolder: true})
	view := l.until("sign-in-1", protocol.BackupSignInFailed)
	_, started := StartBackupSignIn(t.Context(), l.s, signInRequest("2"))
	if started == nil || view.ErrorCode != "not_writable" || len(l.receipts()) != 0 {
		t.Fatalf("%+v, %v", view, started)
	}
	for _, text := range []string{view.Error, started.Error()} {
		if !strings.Contains(text, clusterAuthorityFrozenRefusal) || strings.Contains(text, "master changed") || !strings.HasSuffix(text, "Then sign in again.") {
			t.Errorf("%q", text)
		}
	}
}

func TestSignInFolderNameCountsCharacters(t *testing.T) {
	l := newSignInLab(t)
	name := strings.Repeat("ф", 255)
	folder := l.nexFolder("account-1", name)
	request := signInRequest("1")
	request.FolderName = name
	view := l.signIn(request, "account-1", protocol.BackupSignInDone)
	if view.Source.FolderID != folder || l.registerRepository(request, view).Valid() != nil {
		t.Fatalf("%+v", view.Source)
	}
}

// A folder Nex could not register is not offered, and signing in again keeps the name on record.
func TestSignInNeverFinishesWithASourceItCannotRegister(t *testing.T) {
	l := newSignInLab(t)
	folder := l.nexFolder("account-1", "Usable")
	l.nexFolder("account-1", strings.Repeat("n", 256))
	l.nexFolder("account-1", "two\nlines")
	request := signInRequest("1")
	view := l.signIn(request, "account-1", protocol.BackupSignInNeedsFolder)
	if len(view.Folders) != 1 || view.Folders[0].FolderID != folder {
		t.Fatalf("offered %+v", view.Folders)
	}
	l.complete(request.RequestID, protocol.BackupSignInAnswer{FolderID: folder})
	l.registerRepository(request, l.until(request.RequestID, protocol.BackupSignInDone))
	l.fake.files[folder].Name = strings.Repeat("n", 256)
	again := signInRequest("2")
	again.RepositoryID = request.RepositoryID
	if view := l.signIn(again, "account-1", protocol.BackupSignInDone); view.Source.FolderID != folder || view.Source.FolderName != "Usable" {
		t.Fatalf("%+v", view.Source)
	}
}

func TestEndedSignInsAreBounded(t *testing.T) {
	l := newSignInLab(t)
	l.nexFolder("account-1", "Nex Backups")
	l.signIn(signInRequest("done"), "account-1", protocol.BackupSignInDone)
	for i := range 200 {
		request := signInRequest(fmt.Sprint(i))
		l.fake.advance(time.Second)
		l.start(request)
		if _, err := CancelBackupSignIn(l.s, request.RequestID); err != nil {
			t.Fatal(err)
		}
	}
	l.r.mu.Lock()
	held := len(l.r.byID)
	l.r.mu.Unlock()
	if held > 40 {
		t.Fatalf("%d sign-ins are held", held)
	}
	l.until("sign-in-done", protocol.BackupSignInDone)
	l.until("sign-in-190", protocol.BackupSignInCancelled) // the latest stay readable
}

// The operator gets the whole 30 minutes to register, and the Controller hears of the credential at once.
func TestFinishedSignInHasThirtyMinutesToRegister(t *testing.T) {
	l := newSignInLab(t)
	l.nexFolder("account-1", "Nex Backups")
	answer := l.fake.approve(t, l.start(signInRequest("1")).SignInURL, "account-1")
	l.fake.advance(29 * time.Minute)
	if len(l.reports) != 0 {
		t.Fatal("a report was asked for before there was anything to tell")
	}
	finished := l.fake.now()
	l.complete("sign-in-1", answer)
	if view := l.until("sign-in-1", protocol.BackupSignInDone); view.ExpiresAt.Sub(finished) < 30*time.Minute-time.Second {
		t.Fatalf("only %s to register", view.ExpiresAt.Sub(finished))
	}
	if len(l.reports) != 1 {
		t.Fatal("no report was asked for")
	}
	l.fake.advance(29 * time.Minute)
	l.r.sweep()
	if !l.stored("sign-in-1") {
		t.Fatal("erased too early")
	}
}

func TestSignInRefusesAnotherAccount(t *testing.T) {
	l := newSignInLab(t)
	l.nexFolder("account-1", "Nex Backups")
	l.nexFolder("account-2", "Nex Backups")
	request := signInRequest("1")
	l.registerRepository(request, l.signIn(request, "account-1", protocol.BackupSignInDone))
	again := request
	again.RequestID, again.RegistrationRequestID = "sign-in-again", "register-again"
	view := l.signIn(again, "account-2", protocol.BackupSignInFailed)
	if view.ErrorCode != "wrong_account" || view.Error != "You signed in as account-2@example.com. This repository uses account-1@example.com. Sign in again with that account." {
		t.Fatalf("%+v", view)
	}
	if len(l.receipts()) != 1 {
		t.Fatal("the wrong account was saved")
	}
}

func TestSignInFindsExistingFolder(t *testing.T) {
	for name, app := range map[string]string{"same app": testGoogleApp, "new app": testOtherGoogleApp} {
		t.Run(name, func(t *testing.T) {
			l := newSignInLab(t)
			oldest := l.nexFolder("account-1", "Nex Backups")
			l.fake.advance(time.Hour)
			l.nexFolder("account-1", "Nex Backups")
			l.nexFolder("account-1", "Another folder")
			request := signInRequest("1")
			request.ClientID = app
			if view := l.signIn(request, "account-1", protocol.BackupSignInDone); view.Source.FolderID != oldest || l.fake.count("create") != 0 {
				t.Fatalf("used %+v, made %d folders", view.Source, l.fake.count("create"))
			}
		})
	}
}

func TestSignInIgnoresSharedFolders(t *testing.T) {
	l := newSignInLab(t)
	l.nexFolder("account-2", "Nex Backups", "account-1")
	if view := l.signIn(signInRequest("1"), "account-1", protocol.BackupSignInNeedsFolder); len(view.Folders) != 0 {
		t.Fatalf("offered a folder of another account: %+v", view.Folders)
	}
}

func TestSignInNeedsDriveAccess(t *testing.T) {
	l := newSignInLab(t)
	l.fake.scope = "https://www.googleapis.com/auth/userinfo.email"
	view := l.signIn(signInRequest("1"), "account-1", protocol.BackupSignInFailed)
	if view.ErrorCode != "no_drive_access" || view.Error != "Nex needs access to your Google Drive. Sign in again and allow it." || len(l.receipts()) != 0 {
		t.Fatalf("%+v, %d receipts", view, len(l.receipts()))
	}
}

func TestSignInAsksBeforeMakingAFolder(t *testing.T) {
	l := newSignInLab(t)
	l.fake.listDelay = 6700 * time.Millisecond // as measured
	request := signInRequest("1")
	request.FolderName = "Lab's backups"
	l.signIn(request, "account-1", protocol.BackupSignInNeedsFolder)
	if l.fake.count("create") != 0 || len(l.receipts()) != 0 {
		t.Fatal("a folder or credential was made before the operator answered")
	}
	l.complete(request.RequestID, protocol.BackupSignInAnswer{CreateFolder: true})
	view := l.until(request.RequestID, protocol.BackupSignInDone)
	folder := l.fake.files[view.Source.FolderID]
	if l.fake.count("create") != 1 || folder == nil || folder.Name != "Lab's backups" || folder.Properties[driveRootProperty] != "1" || view.Source.FolderName != folder.Name {
		t.Fatalf("made %+v for %+v", folder, view.Source)
	}
}

// Another cluster made the folder while this one asked: both use the oldest.
func TestSignInUsesTheOldestOfTwoNewFolders(t *testing.T) {
	l := newSignInLab(t)
	l.signIn(signInRequest("1"), "account-1", protocol.BackupSignInNeedsFolder)
	other := l.nexFolder("account-1", "Nex Backups")
	l.complete("sign-in-1", protocol.BackupSignInAnswer{CreateFolder: true})
	if view := l.until("sign-in-1", protocol.BackupSignInDone); view.Source.FolderID != other {
		t.Fatalf("used %s, not the older %s", view.Source.FolderID, other)
	}
}

// Google can be seconds late to list it, so the new folder is not trusted before that time is over.
func TestSignInWaitsForACompetingFolderThatIsListedLate(t *testing.T) {
	l := newSignInLab(t)
	l.signIn(signInRequest("1"), "account-1", protocol.BackupSignInNeedsFolder)
	l.fake.listDelay = 6700 * time.Millisecond // as measured
	other := l.nexFolder("account-1", "Nex Backups")
	l.complete("sign-in-1", protocol.BackupSignInAnswer{CreateFolder: true})
	if view := l.until("sign-in-1", protocol.BackupSignInDone); view.Source.FolderID != other || l.fake.count("create") != 1 {
		t.Fatalf("used %s, not the older %s", view.Source.FolderID, other)
	}
}

func TestSignInKeepsAFolderWhoseReplyWasLost(t *testing.T) {
	l := newSignInLab(t)
	l.signIn(signInRequest("1"), "account-1", protocol.BackupSignInNeedsFolder)
	l.fake.inject(&fakeDriveFault{on: "create", times: 1, lostReply: true})
	l.complete("sign-in-1", protocol.BackupSignInAnswer{CreateFolder: true})
	l.until("sign-in-1", protocol.BackupSignInDone)
	if n := len(l.fake.files); n != 1 {
		t.Fatalf("%d folders were made", n)
	}
}

func TestSignInOffersRenamedFolder(t *testing.T) {
	l := newSignInLab(t)
	renamed := l.nexFolder("account-1", "Old lab")
	view := l.signIn(signInRequest("1"), "account-1", protocol.BackupSignInNeedsFolder)
	if len(view.Folders) != 1 || view.Folders[0].FolderID != renamed || view.Folders[0].FolderName != "Old lab" {
		t.Fatalf("offered %+v", view.Folders)
	}
	if _, err := CompleteBackupSignIn(l.s, "sign-in-1", protocol.BackupSignInAnswer{FolderID: "not-offered"}); err == nil {
		t.Fatal("accepted a folder that was not offered")
	}
	l.complete("sign-in-1", protocol.BackupSignInAnswer{FolderID: renamed})
	if view := l.until("sign-in-1", protocol.BackupSignInDone); view.Source.FolderID != renamed || view.Source.FolderName != "Old lab" || l.fake.count("create") != 0 {
		t.Fatalf("used %+v", view.Source)
	}
}

func TestReconnectNeverMakesAFolder(t *testing.T) {
	l := newSignInLab(t)
	folder := l.nexFolder("account-1", "Nex Backups")
	request := signInRequest("1")
	l.registerRepository(request, l.signIn(request, "account-1", protocol.BackupSignInDone))

	// The stored app is used when none is sent, and the folder keeps its ID under a new name.
	l.fake.files[folder].Name = "Renamed"
	again := protocol.BackupSignInRequest{RequestID: "sign-in-2", RegistrationRequestID: "register-2", RepositoryID: request.RepositoryID}
	if view := l.signIn(again, "account-1", protocol.BackupSignInDone); view.Source.FolderID != folder || view.Source.FolderName != "Renamed" {
		t.Fatalf("signed in again with %+v", view.Source)
	}

	l.fake.remove(l.fake.files[folder])
	l.nexFolder("account-1", "Nex Backups")
	again.RequestID, again.RegistrationRequestID = "sign-in-3", "register-3"
	if view := l.signIn(again, "account-1", protocol.BackupSignInFailed); view.ErrorCode != "folder_missing" || l.fake.count("create") != 0 || l.stored("sign-in-3") {
		t.Fatalf("%+v, %d folders made", view, l.fake.count("create"))
	}
}

func TestSignInAgainNeedsADriveRepositoryAndAnApp(t *testing.T) {
	l := newSignInLab(t)
	request := signInRequest("1")
	request.ClientID, request.ClientSecret = "", ""
	if _, err := StartBackupSignIn(t.Context(), l.s, request); err == nil || !strings.Contains(err.Error(), "Google app") {
		t.Fatalf("started without an app: %v", err)
	}
	backupSaveRepos(t, l.s, protocol.BackupRepository{ID: "repo-1", ClusterID: l.s.State.ClusterID, Name: "NFS", Kind: protocol.BackupRepoKindNFS, MountPath: "/mnt/example",
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export"}})
	if _, err := StartBackupSignIn(t.Context(), l.s, signInRequest("1")); err == nil || !strings.Contains(err.Error(), "not on Google Drive") {
		t.Fatalf("started for another kind of repository: %v", err)
	}
}

func TestSignInAgainWithTheSameApp(t *testing.T) {
	l := newSignInLab(t)
	l.nexFolder("account-1", "Nex Backups")
	request := signInRequest("1")
	l.registerRepository(request, l.signIn(request, "account-1", protocol.BackupSignInDone))
	again := request
	again.RequestID, again.RegistrationRequestID = "sign-in-2", "register-2"
	l.signIn(again, "account-1", protocol.BackupSignInDone) // approve checks that the address asks for a refresh token
	l.fake.noRefresh = true
	again.RequestID, again.RegistrationRequestID = "sign-in-3", "register-3"
	if view := l.signIn(again, "account-1", protocol.BackupSignInFailed); view.ErrorCode != "no_lasting_access" || l.stored("sign-in-3") {
		t.Fatalf("%+v", view)
	}
}

func TestSignInWaitsForDrive(t *testing.T) {
	l := newSignInLab(t)
	l.nexFolder("account-1", "Nex Backups")
	l.fake.inject(&fakeDriveFault{on: "about", status: http.StatusForbidden, body: fakeDriveOff})
	view := l.signIn(signInRequest("1"), "account-1", protocol.BackupSignInDriveOff)
	if view.EnableDriveURL != "https://console.cloud.google.com/flows/enableapi?apiid=drive.googleapis.com&project=123456789012" {
		t.Fatalf("link %q", view.EnableDriveURL)
	}
	// On, off once more, then on, as measured.
	l.fake.inject(&fakeDriveFault{on: "list", times: 1, status: http.StatusForbidden, body: fakeDriveOff})
	if view = l.until("sign-in-1", protocol.BackupSignInDone); view.EnableDriveURL != "" || l.fake.count("list") != 2 {
		t.Fatalf("%+v after %d listings", view, l.fake.count("list"))
	}
	if exchanges := l.fake.count("token"); exchanges != 2 { // the code, then the first access token
		t.Fatalf("%d token requests", exchanges)
	}
}

func TestSignInExpiresAfterThirtyMinutes(t *testing.T) {
	l := newSignInLab(t)
	view := l.start(signInRequest("1"))
	answer := l.fake.approve(t, view.SignInURL, "account-1")
	l.fake.advance(29 * time.Minute)
	l.until("sign-in-1", protocol.BackupSignInPending)
	l.fake.advance(time.Minute)
	if view = l.until("sign-in-1", protocol.BackupSignInExpired); view.SignInURL != "" || view.Error == "" {
		t.Fatalf("%+v", view)
	}
	if _, err := CompleteBackupSignIn(l.s, "sign-in-1", answer); err == nil {
		t.Fatal("an expired sign-in took a code")
	}
	l.r.work.Wait() // its goroutine is gone
}

func TestSecondSignInCancelsTheFirst(t *testing.T) {
	l := newSignInLab(t)
	l.start(signInRequest("1"))
	second := signInRequest("1")
	second.RequestID = "sign-in-2"
	l.start(second)
	l.until("sign-in-1", protocol.BackupSignInCancelled)
	l.until("sign-in-2", protocol.BackupSignInPending)
}

func TestSignInCancel(t *testing.T) {
	l := newSignInLab(t)
	l.nexFolder("account-1", "Nex Backups")
	l.start(signInRequest("1"))
	if view, err := CancelBackupSignIn(l.s, "sign-in-1"); err != nil || view.Status != protocol.BackupSignInCancelled || view.SignInURL != "" {
		t.Fatalf("%+v, %v", view, err)
	}
	l.signIn(signInRequest("2"), "account-1", protocol.BackupSignInDone)
	// Its registration may be on the way, so a finished sign-in stays.
	if view, err := CancelBackupSignIn(l.s, "sign-in-2"); err != nil || view.Status != protocol.BackupSignInDone {
		t.Fatalf("%+v, %v", view, err)
	}
}

func TestSignInAtMostEightAtOnce(t *testing.T) {
	l := newSignInLab(t)
	for i := range backupSignInLimit {
		l.start(signInRequest(fmt.Sprint(i)))
	}
	if _, err := StartBackupSignIn(t.Context(), l.s, signInRequest("more")); err == nil || !strings.Contains(err.Error(), "Too many") {
		t.Fatalf("a ninth sign-in: %v", err)
	}
	// Another one for the same repository takes the place of the first.
	replacement := signInRequest("0")
	replacement.RequestID = "sign-in-again"
	l.start(replacement)
	if _, err := CancelBackupSignIn(l.s, "sign-in-1"); err != nil {
		t.Fatal(err)
	}
	l.start(signInRequest("more"))
}

func TestSignInIsGoneAfterARestart(t *testing.T) {
	l := newSignInLab(t)
	l.start(signInRequest("1"))
	l.stop()
	if _, err := BackupSignInStatus(l.s, "sign-in-1"); !errors.Is(err, ErrPeerAgentUnavailable) {
		t.Fatalf("while Core is stopped: %v", err)
	}
	l.open()
	_, status := BackupSignInStatus(l.s, "sign-in-1")
	_, complete := CompleteBackupSignIn(l.s, "sign-in-1", protocol.BackupSignInAnswer{CreateFolder: true})
	_, cancel := CancelBackupSignIn(l.s, "sign-in-1")
	for _, err := range []error{status, complete, cancel} {
		if !errors.Is(err, ErrBackupSignInUnknown) {
			t.Fatalf("after a restart: %v", err)
		}
	}
	response := httptest.NewRecorder()
	statsChannelHandler(http.NotFoundHandler(), l.s).ServeHTTP(response, httptest.NewRequest("GET", "/backup-sign-in?request_id=sign-in-1", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("status answered HTTP %d", response.Code)
	}
}

func TestSignInMasterChangeSavesNothing(t *testing.T) {
	for name, change := range map[string]func(*clusterPeerState){
		"handed off": func(state *clusterPeerState) { state.Transfer = &clusterTransferRecord{HandedOff: true} },
		"membership alone": func(state *clusterPeerState) {
			state.Membership.MasterHostID, state.Membership.NextSanlockHostID = "host-other", 10
			state.Membership.Members = append(state.Membership.Members, protocol.ClusterMember{HostID: "host-other", Hostname: "other", SanlockHostID: 9,
				CertificateSHA256: strings.Repeat("a", 64), Generation: state.Membership.Generation, Status: "ready", ObservedAt: time.Now().UTC()})
		},
	} {
		t.Run(name, func(t *testing.T) {
			l := newSignInLab(t)
			l.nexFolder("account-1", "Nex Backups")
			l.fake.inject(&fakeDriveFault{on: "about", times: 1, status: http.StatusForbidden, body: fakeDriveOff, before: func() {
				state, err := loadClusterPeer(l.s)
				if err != nil {
					t.Error(err)
				}
				change(&state)
				if err := state.Membership.Valid(); err != nil {
					t.Error(err)
				}
				if err := saveClusterPeer(l.s, state); err != nil {
					t.Error(err)
				}
			}})
			if view := l.signIn(signInRequest("1"), "account-1", protocol.BackupSignInFailed); view.ErrorCode != "master_changed" || len(l.receipts()) != 0 {
				t.Fatalf("%+v, %d receipts", view, len(l.receipts()))
			}
			if _, err := StartBackupSignIn(t.Context(), l.s, signInRequest("2")); err == nil {
				t.Fatal("a host that is not the master started a sign-in")
			}
		})
	}
}

func TestSignInRefusesAWrongState(t *testing.T) {
	l := newSignInLab(t)
	l.nexFolder("account-1", "Nex Backups")
	answer := l.fake.approve(t, l.start(signInRequest("1")).SignInURL, "account-1")
	other := l.fake.approve(t, l.start(signInRequest("2")).SignInURL, "account-1")
	if _, err := CompleteBackupSignIn(l.s, "sign-in-1", other); err == nil || err.Error() != "This answer from Google is for another sign-in. Start again." {
		t.Fatalf("a wrong state: %v", err)
	}
	if l.fake.count("token") != 0 {
		t.Fatal("a code with a wrong state reached Google")
	}
	l.complete("sign-in-1", answer) // the right one still works
	l.until("sign-in-1", protocol.BackupSignInDone)
	if _, err := CompleteBackupSignIn(l.s, "sign-in-1", protocol.BackupSignInAnswer{Code: "4/fake-another-code", State: answer.State}); err == nil {
		t.Fatal("a used state was taken again")
	}
}

func TestSignInRepeatedCompleteIsTheSameAnswer(t *testing.T) {
	l := newSignInLab(t)
	request := signInRequest("1")
	answer := l.fake.approve(t, l.start(request).SignInURL, "account-1")
	folder := protocol.BackupSignInAnswer{CreateFolder: true}
	l.complete(request.RequestID, answer)
	l.complete(request.RequestID, answer)
	l.until(request.RequestID, protocol.BackupSignInNeedsFolder)
	l.complete(request.RequestID, answer)
	l.complete(request.RequestID, folder)
	l.complete(request.RequestID, folder)
	l.until(request.RequestID, protocol.BackupSignInDone)
	for _, repeated := range []protocol.BackupSignInAnswer{answer, folder} {
		if view, err := CompleteBackupSignIn(l.s, request.RequestID, repeated); err != nil || view.Status != protocol.BackupSignInDone {
			t.Fatalf("a repeated answer: %+v, %v", view, err)
		}
	}
	if l.fake.count("create") != 1 {
		t.Fatalf("%d folders were made", l.fake.count("create"))
	}
}

func TestSignInRefusedByGoogle(t *testing.T) {
	const general = "Google did not finish the sign-in. Sign in again in a few minutes."
	for name, c := range map[string]struct {
		googleError      string
		fault            *fakeDriveFault
		code, text, hide string
	}{
		"not approved":    {googleError: "access_denied", code: "not_approved", text: "You did not approve Nex in Google. Sign in again and approve it."},
		"another refusal": {googleError: "fake_refusal", code: "google_refused", text: "Google refused the sign-in.", hide: "fake_refusal"},
		"used code":       {fault: &fakeDriveFault{on: "token", status: 400, body: `{"error":"invalid_grant","error_description":"fake detail"}`}, code: "code_refused", text: "Sign in again.", hide: "fake detail"},
		"wrong app":       {fault: &fakeDriveFault{on: "token", status: 401, body: `{"error":"invalid_client","error_description":"fake detail"}`}, code: "app_refused", text: "Download its file again", hide: "fake detail"},
		"no connection":   {fault: &fakeDriveFault{on: "token", drop: true}, code: "unreachable", text: "internet connection", hide: "127.0.0.1"},
		"broken answer":   {fault: &fakeDriveFault{on: "token", status: 500, body: `fake detail`}, code: "failed", text: general, hide: "fake detail"},
		"empty answer":    {fault: &fakeDriveFault{on: "token", status: 200, body: ``}, code: "failed", text: general},
		"odd answer":      {fault: &fakeDriveFault{on: "token", status: 200, body: `{}`}, code: "failed", text: general},
		"unknown refusal": {fault: &fakeDriveFault{on: "token", status: 400, body: `{"error":"invalid_request","error_description":"fake detail"}`}, code: "failed", text: general, hide: "invalid_request"},
		"Drive is broken": {fault: &fakeDriveFault{on: "about", status: 500, body: `fake detail`}, code: "failed", text: general, hide: "HTTP"},
		"Drive refuses":   {fault: &fakeDriveFault{on: "about", status: 403, body: `{"error":{"errors":[{"reason":"domainPolicy","message":"fake detail"}]}}`}, code: "failed", text: general, hide: "domainPolicy"},
		"no account":      {fault: &fakeDriveFault{on: "about", status: 200, body: `{}`}, code: "failed", text: general},
		"token ended":     {fault: &fakeDriveFault{on: "about", status: 401, body: `fake detail`}, code: "failed", text: general, hide: "401"},
		"Drive is full":   {fault: &fakeDriveFault{on: "list", status: 403, body: fakeDriveFull}, code: "drive_full", text: "Free up space, then sign in again."},
	} {
		t.Run(name, func(t *testing.T) {
			l := newSignInLab(t)
			answer := l.fake.approve(t, l.start(signInRequest("1")).SignInURL, "account-1")
			if c.googleError != "" {
				answer.Code, answer.Error = "", c.googleError
			} else {
				l.fake.inject(c.fault)
			}
			l.complete("sign-in-1", answer)
			view := l.until("sign-in-1", protocol.BackupSignInFailed)
			if view.ErrorCode != c.code || !strings.Contains(view.Error, c.text) || c.hide != "" && strings.Contains(view.Error, c.hide) || len(l.receipts()) != 0 {
				t.Fatalf("%+v", view)
			}
		})
	}
}

func TestSignInWithAnUntrustedCertificate(t *testing.T) {
	l := newSignInLab(t)
	answer := l.fake.approve(t, l.start(signInRequest("1")).SignInURL, "account-1")
	driveEnv.tls = &tls.Config{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12}
	l.complete("sign-in-1", answer)
	if view := l.until("sign-in-1", protocol.BackupSignInFailed); view.ErrorCode != "certificate_refused" || !strings.HasSuffix(view.Error, "then sign in again.") {
		t.Fatalf("%+v", view)
	}
}

// The operator is told where to look, and the log says what went wrong.
func TestSignInThatCannotBeSaved(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	l := newSignInLab(t)
	l.nexFolder("account-1", "Nex Backups")
	answer := l.fake.approve(t, l.start(signInRequest("1")).SignInURL, "account-1")
	if err := os.WriteFile(filepath.Join(l.s.dir, "backup-credential-key"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	l.complete("sign-in-1", answer)
	view := l.until("sign-in-1", protocol.BackupSignInFailed)
	if view.ErrorCode != "not_saved" || view.Error != errSignInStorage.text || strings.Contains(view.Error, "/") {
		t.Fatalf("%+v", view)
	}
	l.stop()
	if !strings.Contains(logged.String(), "backup-credential-key") {
		t.Fatalf("log: %s", logged.String())
	}
	l.open()
}

// What only the caller of a start, not the sign-in, gets to read.
func TestSignInStartTexts(t *testing.T) {
	l := newSignInLab(t)
	l.nexFolder("account-1", "Nex Backups")
	request := signInRequest("1")
	l.registerRepository(request, l.signIn(request, "account-1", protocol.BackupSignInDone))
	request.RegistrationRequestID = "register-2"
	if _, err := StartBackupSignIn(t.Context(), l.s, request); err == nil || err.Error() != "The repository already uses this sign-in. To change its account access, start a new sign-in." {
		t.Errorf("a registered sign-in: %v", err)
	}
	l.fake.advance(31 * time.Minute)
	if view := l.until(request.RequestID, protocol.BackupSignInExpired); view.Error != "The time to use this sign-in is over. If the repository was not added, start again." {
		t.Errorf("a registered sign-in after its time: %q", view.Error)
	}

	request = signInRequest("2")
	l.signIn(request, "account-1", protocol.BackupSignInDone)
	request.RegistrationRequestID = "register-3"
	never := make(chan storeRunRequest)
	storeRunners.Store(l.s.dir, &storeRunnerRegistration{ch: never, done: make(chan struct{}), started: time.Now()})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	_, err := StartBackupSignIn(ctx, l.s, request)
	storeRunners.Delete(l.s.dir)
	if err == nil || err.Error() != "Nex Core is busy. Try again in a minute." {
		t.Errorf("a busy Core: %v", err)
	}

	l.stop()
	result := executeBackupSignIn(t.Context(), l.s, protocol.ClusterRequest{RequestID: "relay", ClusterID: l.s.State.ClusterID, HostID: l.s.State.HostID,
		Action: protocol.BackupSignInCancelAction, BackupSignIn: &protocol.BackupSignInCall{RequestID: "sign-in-2"}})
	if result.Error != "Nex Core is starting. Try again in a minute." {
		t.Errorf("a stopped Core: %q", result.Error)
	}
	l.open()
}

func TestSignInWithAWrongClock(t *testing.T) {
	l := newSignInLab(t)
	answer := l.fake.approve(t, l.start(signInRequest("1")).SignInURL, "account-1")
	l.fake.clockMu.Lock()
	l.fake.skew = -70 * 365 * 24 * time.Hour
	l.fake.clockMu.Unlock()
	l.complete("sign-in-1", answer)
	if view := l.until("sign-in-1", protocol.BackupSignInFailed); view.ErrorCode != "clock_wrong" {
		t.Fatalf("%+v", view)
	}
}

// Everything a client, a log or the disk can show of a sign-in, against every secret Google saw.
func TestSignInKeepsItsSecrets(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	l := newSignInLab(t)
	var shown []byte
	show := func(v any) {
		raw, _ := json.Marshal(v)
		shown = append(shown, raw...)
	}
	relay := func(action string, call protocol.BackupSignInCall) protocol.ClusterResult {
		result := executeBackupSignIn(t.Context(), l.s, protocol.ClusterRequest{RequestID: "relay", ClusterID: l.s.State.ClusterID, HostID: l.s.State.HostID, Action: action, BackupSignIn: &call})
		show(result)
		return result
	}
	request := signInRequest("1")
	started := relay(protocol.BackupSignInStartAction, protocol.BackupSignInCall{Start: &request})
	answer := l.fake.approve(t, started.BackupSignIn.SignInURL, "account-1")
	wrong := answer
	wrong.State = "fake-wrong-state"
	if result := relay(protocol.BackupSignInCompleteAction, protocol.BackupSignInCall{RequestID: request.RequestID, Answer: &wrong}); result.Status != "failed" {
		t.Fatalf("%+v", result)
	}
	relay(protocol.BackupSignInCompleteAction, protocol.BackupSignInCall{RequestID: request.RequestID, Answer: &answer})
	show(l.until(request.RequestID, protocol.BackupSignInNeedsFolder))
	relay(protocol.BackupSignInCompleteAction, protocol.BackupSignInCall{RequestID: request.RequestID, Answer: &protocol.BackupSignInAnswer{CreateFolder: true}})
	show(l.until(request.RequestID, protocol.BackupSignInDone))
	show(l.receipts())

	// One that fails after the exchange, and one Google refuses.
	l.fake.scope = "openid"
	show(l.signIn(signInRequest("2"), "account-1", protocol.BackupSignInFailed))
	l.fake.inject(&fakeDriveFault{on: "token", drop: true})
	show(l.signIn(signInRequest("3"), "account-1", protocol.BackupSignInFailed))
	show(l.s.State)

	err := filepath.WalkDir(l.s.dir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() {
			var raw []byte
			raw, err = os.ReadFile(path)
			shown = append(shown, raw...)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(l.fake.secrets) < 8 {
		t.Fatalf("only %d secrets were used", len(l.fake.secrets))
	}
	for _, secret := range l.fake.secrets {
		if bytes.Contains(shown, []byte(secret)) || strings.Contains(logged.String(), secret) {
			t.Errorf("%.12s… was shown, stored in the clear or logged", secret)
		}
	}
}

func TestAbandonedSignInIsErased(t *testing.T) {
	for name, c := range map[string]struct {
		use    func(l *signInLab, request protocol.BackupSignInRequest, view protocol.BackupSignIn)
		erased bool
	}{
		"never registered": {func(*signInLab, protocol.BackupSignInRequest, protocol.BackupSignIn) {}, true},
		"registered": {func(l *signInLab, request protocol.BackupSignInRequest, view protocol.BackupSignIn) {
			l.registerRepository(request, view)
		}, false},
		"registration queued": {func(l *signInLab, request protocol.BackupSignInRequest, _ protocol.BackupSignIn) {
			l.queue(request.RegistrationRequestID, "pending")
		}, false},
		"registration preparing": {func(l *signInLab, _ protocol.BackupSignInRequest, view protocol.BackupSignIn) {
			l.Cleanup(beginBackupCredentialPreparation(l.s, view.Receipt))
		}, false},
		"registration failed": {func(l *signInLab, request protocol.BackupSignInRequest, _ protocol.BackupSignIn) {
			l.queue(request.RegistrationRequestID, "failed")
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			l := newSignInLab(t)
			l.nexFolder("account-1", "Nex Backups")
			request := signInRequest("1")
			view := l.signIn(request, "account-1", protocol.BackupSignInDone)
			c.use(l, request, view)
			l.fake.advance(30 * time.Minute)
			l.r.sweep()
			if !l.stored(request.RequestID) {
				t.Fatal("erased while its registration can still be on the way from the Controller")
			}
			l.fake.advance(time.Minute)
			l.r.sweep()
			if l.stored(request.RequestID) == c.erased {
				t.Fatalf("erased: %v, want %v", !c.erased, c.erased)
			}
		})
	}
}

func TestAbandonedSignInIsErasedAfterARestart(t *testing.T) {
	l := newSignInLab(t)
	l.nexFolder("account-1", "Nex Backups")
	l.signIn(signInRequest("1"), "account-1", protocol.BackupSignInDone)
	used := signInRequest("2")
	l.registerRepository(used, l.signIn(used, "account-1", protocol.BackupSignInDone))
	other := backupTestCredHandoff(t, l.s, "sftp-1", "backup-credential:sftp:register-sftp", "repo-3", protocol.StorageCredentials{Username: "backup", SSHPrivateKey: "private-example-key"})
	l.stop()
	l.open()
	l.r.sweep()
	if !l.stored("sign-in-1") {
		t.Fatal("erased before a registration on its way could arrive")
	}
	l.fake.advance(time.Minute)
	l.r.sweep()
	if l.stored("sign-in-1") || !l.stored("sign-in-2") {
		t.Fatalf("unused kept: %v, used kept: %v", l.stored("sign-in-1"), l.stored("sign-in-2"))
	}
	if !slices.ContainsFunc(l.receipts(), func(r protocol.StorageCredentialReceipt) bool { return r.Receipt == other && r.Status == "ready" }) {
		t.Fatal("erased a credential of another kind")
	}
	if _, err := StartBackupSignIn(t.Context(), l.s, signInRequest("1")); err == nil {
		t.Fatal("started again under the request ID of an erased credential")
	}
}

// A cancelled sign-in can already have saved its credential.
func TestCancelledSignInKeepsNoCredential(t *testing.T) {
	l := newSignInLab(t)
	l.nexFolder("account-1", "Nex Backups")
	l.signIn(signInRequest("1"), "account-1", protocol.BackupSignInDone)
	l.r.mu.Lock()
	l.r.byID["sign-in-1"].end(protocol.BackupSignInCancelled, "", "")
	l.r.mu.Unlock()
	l.fake.advance(time.Minute)
	l.r.sweep()
	if l.stored("sign-in-1") {
		t.Fatal("kept")
	}
}

func TestFailedRegistrationKeepsTheSignIn(t *testing.T) {
	l := newSignInLab(t)
	l.nexFolder("account-1", "Nex Backups")
	request := signInRequest("1")
	first := l.signIn(request, "account-1", protocol.BackupSignInDone)
	retry := request
	retry.RegistrationRequestID = "register-retry"

	l.queue(request.RegistrationRequestID, "pending")
	if _, err := StartBackupSignIn(t.Context(), l.s, retry); err == nil {
		t.Fatal("took the credential away from a queued registration")
	}
	l.queue(request.RegistrationRequestID, "failed")
	l.fake.advance(20 * time.Minute)
	asked := len(l.fake.requests)
	view := l.start(retry)
	if view.Status != protocol.BackupSignInDone || view.Receipt != first.Receipt || !view.ExpiresAt.After(first.ExpiresAt) || len(l.fake.requests) != asked {
		t.Fatalf("%+v, %d requests to Google", view, len(l.fake.requests)-asked)
	}
	if again := l.start(retry); again.Receipt != first.Receipt {
		t.Fatalf("a repeated retry: %+v", again)
	}
	repo := protocol.BackupRepository{ID: request.RepositoryID, ClusterID: l.s.State.ClusterID, Kind: protocol.BackupRepoKindGDrive, CredentialRef: view.Receipt, GDriveSource: view.Source}
	if _, err := ResolveBackupCredentialForRegistration(l.s, repo, "register-retry"); err != nil {
		t.Fatalf("the new registration cannot use it: %v", err)
	}
	if _, err := ResolveBackupCredentialForRegistration(l.s, repo, request.RegistrationRequestID); err == nil {
		t.Fatal("the failed registration can still use it")
	}
	l.fake.advance(20 * time.Minute)
	l.r.sweep()
	if !l.stored(request.RequestID) {
		t.Fatal("the retry did not renew its time")
	}
	l.registerRepository(request, view)
	retry.RegistrationRequestID = "register-third"
	if _, err := StartBackupSignIn(t.Context(), l.s, retry); err == nil {
		t.Fatal("took the credential away from a registered repository")
	}
}

// The whole way: a registration that fails, its retry without Google, queued as the time ends, then
// signing in again and replacing the credential. The erase runs after every step.
func TestSignInRegistersForReal(t *testing.T) {
	l := newSignInLab(t)
	folder := l.nexFolder("account-1", "Nex Backups")
	register := func(operationID, replace string, view protocol.BackupSignIn, folderID, want string) {
		t.Helper()
		source := *view.Source
		source.FolderID = folderID
		cmd := protocol.Command{OperationID: operationID, Kind: "backup-repository-register", ReplaceRepository: replace,
			BackupRepository: &protocol.BackupRepository{ID: "repo-1", ClusterID: l.s.State.ClusterID, SiteName: "Site", Name: "Drive",
				Kind: protocol.BackupRepoKindGDrive, CredentialRef: view.Receipt, GDriveSource: &source}}
		if err := applyResponse(l.s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
			t.Fatal(err)
		}
		l.fake.advance(2 * time.Minute)
		l.r.sweep()
		response := acceptBackupRequest(t.Context(), l.s, BackupRequest{Command: &cmd})
		if err := completeBackupMetadataRequest(l.s, operationID, cmd, response, nil); err != nil {
			t.Fatal(err)
		}
		if response.Result == nil || response.Result.Status != want {
			t.Fatalf("%s: %+v, want %s", operationID, response, want)
		}
		l.r.sweep()
	}
	request := signInRequest("1")
	view := l.signIn(request, "account-1", protocol.BackupSignInDone)
	register("register-1", "", view, "folder-gone", "failed")

	exchanged := len(l.fake.apps)
	request.RegistrationRequestID = "register-retry"
	view = l.start(request)
	if len(l.fake.apps) != exchanged {
		t.Fatal("the retry asked Google")
	}
	l.fake.advance(30 * time.Minute)
	register("register-retry", "", view, folder, "succeeded")
	l.fake.advance(3 * time.Hour)
	l.r.sweep()
	if !l.stored("sign-in-1") {
		t.Fatal("erased the credential of a registered repository")
	}

	again := protocol.BackupSignInRequest{RequestID: "sign-in-2", RegistrationRequestID: "register-2", RepositoryID: "repo-1"}
	register("register-2", "repo-1", l.signIn(again, "account-1", protocol.BackupSignInDone), folder, "succeeded")
	l.fake.advance(3 * time.Hour)
	l.r.sweep()
	saved, err := GetClusterBackupRepository(l.s, "repo-1")
	if err != nil || l.stored("sign-in-1") || !l.stored("sign-in-2") {
		t.Fatalf("%v, old kept: %v, new kept: %v", err, l.stored("sign-in-1"), l.stored("sign-in-2"))
	}
	if _, err := ResolveBackupCredential(l.s, saved); err != nil {
		t.Fatal(err)
	}
}

// Core itself: the relayed start, the status channel, the erase on Run's loop, and a stop with a sign-in open.
func TestSignInRunsInCore(t *testing.T) {
	fake := newFakeDrive(t)
	fastDrivePoll(t)
	var mu sync.Mutex
	pending := []protocol.ClusterRequest{}
	results := map[string]protocol.ClusterResult{}
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report protocol.ReportRequest
		_ = json.NewDecoder(r.Body).Decode(&report)
		mu.Lock()
		defer mu.Unlock()
		for _, result := range report.ClusterResults {
			results[result.RequestID] = result
		}
		response := protocol.ReportResponse{ClusterRequests: pending}
		pending = nil
		_ = json.NewEncoder(w).Encode(response)
	}))
	identity.ClusterID = "cluster-1"
	s := testStore(t)
	s.State = identity
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	l := &signInLab{T: t, s: s, fake: fake}
	l.nexFolder("account-1", "Nex Backups")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: 100 * time.Millisecond, ProbeTimeout: 20 * time.Millisecond})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	}()
	relay := func(id, action string, call protocol.BackupSignInCall) *protocol.BackupSignIn {
		t.Helper()
		mu.Lock()
		pending = append(pending, protocol.ClusterRequest{RequestID: id, ClusterID: identity.ClusterID, HostID: identity.HostID, Action: action, BackupSignIn: &call})
		mu.Unlock()
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			mu.Lock()
			result, ok := results[id]
			mu.Unlock()
			if ok {
				if result.Status != "succeeded" {
					t.Fatalf("%s: %+v", id, result)
				}
				return result.BackupSignIn
			}
		}
		t.Fatalf("%s was not answered", id)
		return nil
	}
	request := signInRequest("1")
	view := relay("relay-1", protocol.BackupSignInStartAction, protocol.BackupSignInCall{Start: &request})
	answer := fake.approve(t, view.SignInURL, "account-1")
	relay("relay-2", protocol.BackupSignInCompleteAction, protocol.BackupSignInCall{RequestID: request.RequestID, Answer: &answer})
	l.until(request.RequestID, protocol.BackupSignInDone)

	response := httptest.NewRecorder()
	statsChannelHandler(http.NotFoundHandler(), s).ServeHTTP(response, httptest.NewRequest("GET", "/backup-sign-in?request_id=sign-in-1", nil))
	var status protocol.BackupSignIn
	if json.Unmarshal(response.Body.Bytes(), &status) != nil || response.Code != http.StatusOK || status.Status != protocol.BackupSignInDone {
		t.Fatalf("HTTP %d %s", response.Code, response.Body)
	}
	// A retry moves the credential on Run's loop.
	request.RegistrationRequestID = "register-retry"
	relay("relay-3", protocol.BackupSignInStartAction, protocol.BackupSignInCall{Start: &request})

	fake.advance(32 * time.Minute)
	for deadline := time.Now().Add(20 * time.Second); l.stored(request.RequestID); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("Core did not erase the abandoned sign-in")
		}
	}
	open := signInRequest("2")
	relay("relay-4", protocol.BackupSignInStartAction, protocol.BackupSignInCall{Start: &open})
}

func TestSignInBindsRegistrationToSelectedFolder(t *testing.T) {
	l := newSignInLab(t)
	l.nexFolder("account-1", "Nex Backups")
	req := signInRequest("1")
	view := l.signIn(req, "account-1", protocol.BackupSignInDone)
	alternate := l.fake.add("account-1", driveFile{Name: "Other", MimeType: driveFolderType}, nil, "account-2")
	source := *view.Source
	source.FolderID = alternate.ID
	repo := protocol.BackupRepository{ID: req.RepositoryID, ClusterID: l.s.State.ClusterID, Name: "Drive", SiteName: "site-a", Kind: protocol.BackupRepoKindGDrive, CredentialRef: view.Receipt, GDriveSource: &source}
	before := len(l.fake.requests)
	if _, err := prepareBackupRepositoryForRegistration(t.Context(), l.s, repo, req.RegistrationRequestID, "", nil); err == nil || len(l.fake.requests) != before {
		t.Fatal("registration used a folder outside the sign-in")
	}
	source.FolderID = view.Source.FolderID
	source.FolderName = "Renamed"
	source.AccountEmail = "other@example.com"
	prepared, err := prepareBackupRepositoryForRegistration(t.Context(), l.s, repo, req.RegistrationRequestID, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if *prepared.GDriveSource != *view.Source || !preparedBackupRepositoryMatches(repo, prepared) {
		t.Fatalf("registration did not use Google's account and folder: %+v", prepared.GDriveSource)
	}
}

func TestSignInSweepsDuplicateRegistrationCredential(t *testing.T) {
	l := newSignInLab(t)
	l.nexFolder("account-1", "Nex Backups")
	req := signInRequest("1")
	view := l.signIn(req, "account-1", protocol.BackupSignInDone)
	l.registerRepository(req, view)
	l.queue(req.RegistrationRequestID, "succeeded")
	if err := saveClusterBackupMetadataReceipt(l.s, protocol.BackupMetadataReceipt{OperationID: req.RegistrationRequestID, Kind: "backup-repository-register",
		IntentSHA256: strings.Repeat("a", 64), Status: "succeeded", ObservedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	req.RequestID = "different"
	l.signIn(req, "account-1", protocol.BackupSignInDone)
	l.fake.advance(time.Hour)
	l.r.sweep()
	if l.stored(req.RequestID) || !l.stored(view.RequestID) {
		t.Fatal("the sweep should keep only the credential in use")
	}
}
