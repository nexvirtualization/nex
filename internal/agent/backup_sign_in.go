// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const (
	driveConsentURL = "https://accounts.google.com/o/oauth2/v2/auth"
	driveScope      = "https://www.googleapis.com/auth/drive"
	driveEnableURL  = "https://console.cloud.google.com/flows/enableapi?apiid=drive.googleapis.com&project="

	backupSignInLife  = 30 * time.Minute // to finish it, then again to register the repository
	backupSignInGrace = time.Minute      // for a registration that is on its way from the Controller
	backupSignInLimit = 8
	backupSignInEnded = 32 // ended ones kept, so a client can still read how they ended
)

// driveProject is the number of the app's Google project, which its client ID starts with.
var driveProject = regexp.MustCompile(`^[0-9]+`)

// backupSignInDrivePoll is how often to look whether Drive is turned on. It is a variable for tests only.
var backupSignInDrivePoll = 10 * time.Second

// ErrBackupSignInUnknown means Core does not hold the sign-in, as after a restart.
var ErrBackupSignInUnknown = errors.New(protocol.BackupSignInUnknown)

// backupSignInFailure ends a sign-in with a code for the client and a text for the operator.
type backupSignInFailure struct{ code, text string }

func (e backupSignInFailure) Error() string { return e.text }

var (
	errSignInNotApproved   = backupSignInFailure{"not_approved", "You did not approve Nex in Google. Sign in again and approve it."}
	errSignInRefused       = backupSignInFailure{"google_refused", "Google refused the sign-in. Check your Google app, then sign in again."}
	errSignInApp           = backupSignInFailure{"app_refused", "Google did not accept your Google app. Download its file again, then sign in again."}
	errSignInCode          = backupSignInFailure{"code_refused", "Google did not accept the code. Sign in again."}
	errSignInDriveAccess   = backupSignInFailure{"no_drive_access", "Nex needs access to your Google Drive. Sign in again and allow it."}
	errSignInNoRefresh     = backupSignInFailure{"no_lasting_access", "Google did not give Nex lasting access. Sign in again."}
	errSignInFolderMissing = backupSignInFailure{"folder_missing", "Nex cannot see this repository's folder in Google Drive. If it is in the trash, restore it, then sign in again."}
	errSignInMaster        = backupSignInFailure{"master_changed", "The cluster master changed. Sign in again."}
	errSignInCluster       = backupSignInFailure{"cluster_changed", "This host is now in another cluster. Sign in again."}
	errSignInClock         = backupSignInFailure{"clock_wrong", "This host's clock is wrong. Correct the time, then sign in again."}
	errSignInCertificate   = backupSignInFailure{"certificate_refused", "Nex could not verify Google's certificate. Check whether your network inspects HTTPS traffic, then sign in again."}
	errSignInDriveFull     = backupSignInFailure{"drive_full", "Google Drive is full. Free up space, then sign in again."}
	errSignInStorage       = backupSignInFailure{"not_saved", "Nex could not use its storage on the cluster master. Check its disk space and log, then sign in again."}
	errSignInUnfinished    = backupSignInFailure{"failed", "Google did not finish the sign-in. Sign in again in a few minutes."}
	errSignInUnreachable   = backupSignInFailure{"unreachable", "Nex could not reach Google. Check this host's internet connection, then sign in again."}

	errSignInOtherRequest = errors.New("This request ID belongs to another sign-in. Start again with a new one.")
)

// signInStorageFailure logs why Core's own storage failed and returns what the operator reads.
func signInStorageFailure(err error) error {
	log.Printf("Google sign-in: %v", err)
	return errSignInStorage
}

type backupSignIn struct {
	view      protocol.BackupSignIn
	request   protocol.BackupSignInRequest // with a hash in place of the client secret
	clusterID string
	recorded  *protocol.BackupGDriveSource // of the repository, when signing in again
	state     string
	answered  map[string]bool // hashes of the answers taken, so a repeated one is known
	answers   chan protocol.BackupSignInAnswer
	cancel    context.CancelFunc
}

func (in *backupSignIn) unfinished() bool {
	switch in.view.Status {
	case protocol.BackupSignInPending, protocol.BackupSignInDriveOff, protocol.BackupSignInNeedsFolder:
		return true
	}
	return false
}

// repeats is whether a start under the same request ID asks for this sign-in. Only the registration may
// differ. A client that no longer has the app's file leaves the app out.
func (in *backupSignIn) repeats(asked protocol.BackupSignInRequest) bool {
	if asked.ClientID == "" {
		asked.ClientID, asked.ClientSecret = in.request.ClientID, in.request.ClientSecret
	}
	asked.RegistrationRequestID = in.request.RegistrationRequestID
	return asked == in.request
}

// end closes a sign-in. A credential it saved is no longer held, so sweep erases it.
func (in *backupSignIn) end(status, code, text string) {
	in.view = protocol.BackupSignIn{RequestID: in.view.RequestID, RepositoryID: in.view.RepositoryID, ExpiresAt: in.view.ExpiresAt,
		Status: status, ErrorCode: code, Error: text}
	in.cancel()
}

// backupSignIns are the Google sign-ins of one running Core. They are kept in memory only; the app's
// secret, the code and the PKCE verifier live no longer than the goroutine of their sign-in.
type backupSignIns struct {
	s          *Store
	ctx        context.Context
	reportSoon chan<- struct{}
	started    time.Time
	work       sync.WaitGroup

	mu     sync.Mutex
	closed bool
	byID   map[string]*backupSignIn
}

var backupSignInRegisters sync.Map // Store directory to its *backupSignIns while Run is active

func startBackupSignIns(ctx context.Context, s *Store, reportSoon chan<- struct{}) (r *backupSignIns, stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	r = &backupSignIns{s: s, ctx: ctx, reportSoon: reportSoon, started: driveEnv.now(), byID: map[string]*backupSignIn{}}
	backupSignInRegisters.Store(s.dir, r)
	return r, func() {
		backupSignInRegisters.CompareAndDelete(s.dir, r)
		cancel()
		r.mu.Lock()
		r.closed = true
		r.mu.Unlock()
		r.work.Wait()
	}
}

func backupSignInsOf(s *Store) (*backupSignIns, error) {
	if s != nil {
		if r, ok := backupSignInRegisters.Load(s.dir); ok {
			return r.(*backupSignIns), nil
		}
	}
	return nil, ErrPeerAgentUnavailable
}

// expire ends what is past its time. The caller holds r.mu.
func (r *backupSignIns) expire() {
	now := driveEnv.now()
	for _, in := range r.byID {
		done := in.view.Status == protocol.BackupSignInDone
		if in.unfinished() && !now.Before(in.view.ExpiresAt) || done && !now.Before(in.view.ExpiresAt.Add(backupSignInGrace)) {
			text := "This sign-in was open too long. Start again."
			if done {
				text = "The time to use this sign-in is over. If the repository was not added, start again."
			}
			in.end(protocol.BackupSignInExpired, "", text)
		}
	}
}

// find returns a sign-in. The caller holds r.mu.
func (r *backupSignIns) find(requestID string) (*backupSignIn, error) {
	r.expire()
	if in := r.byID[requestID]; in != nil {
		return in, nil
	}
	return nil, ErrBackupSignInUnknown
}

// sweep erases Google sign-ins no repository uses: those that were not registered in time, and those
// an earlier run of Core left behind. It runs on Run's loop, where a queued registration is already in
// the journal and so protects its credential.
func (r *backupSignIns) sweep() {
	r.mu.Lock()
	r.expire()
	r.mu.Unlock()
	if driveEnv.now().Before(r.started.Add(backupSignInGrace)) {
		return
	}
	// A damaged receipt is reported with the inventory; the others are still listed.
	receipts, _ := BackupCredentialReceipts(r.s)
	// Read after the receipts: a sign-in is in byID before its receipt exists.
	r.mu.Lock()
	receipts = slices.DeleteFunc(receipts, func(receipt protocol.StorageCredentialReceipt) bool {
		in := r.byID[receipt.RequestID]
		return !receipt.RetireEligible || !strings.HasPrefix(receipt.RegistrationRequestID, "backup-credential:"+protocol.BackupRepoKindGDrive+":") ||
			in != nil && (in.unfinished() || in.view.Status == protocol.BackupSignInDone)
	})
	r.mu.Unlock()
	for _, receipt := range receipts {
		if _, err := RetireUnusedBackupCredential(r.s, receipt.Receipt, receipt.ClusterID, receipt.HostID); err != nil {
			log.Printf("an unused Google sign-in could not be erased: %v", err)
		}
	}
}

// signInWritable is why this host cannot save a sign-in for the cluster now, if it cannot.
func signInWritable(s *Store, clusterID string) error {
	err := masterBackupCluster(s, clusterID)
	if errors.Is(err, notBackupMasterError{}) {
		return err
	}
	if err != nil {
		if membership, readErr := Membership(s); readErr == nil && membership.ClusterID != clusterID {
			return errSignInCluster
		}
		return signInStorageFailure(err)
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		return backupSignInFailure{"not_writable", "Nex cannot save a sign-in now: " + err.Error() + ". Then sign in again."}
	}
	return nil
}

// StartBackupSignIn opens a Google sign-in on the cluster master. Repeating a request returns the same
// sign-in. A finished one whose registration failed moves to a new registration without asking Google again.
func StartBackupSignIn(ctx context.Context, s *Store, request protocol.BackupSignInRequest) (protocol.BackupSignIn, error) {
	var none protocol.BackupSignIn
	r, err := backupSignInsOf(s)
	if err != nil {
		return none, err
	}
	if err := request.Valid(); err != nil {
		return none, err
	}
	clusterID := s.State.ClusterID
	if err := signInWritable(s, clusterID); err != nil {
		return none, err
	}
	if request.FolderName == "" {
		request.FolderName = protocol.BackupGDriveFolder
	}
	asked := request
	if asked.ClientSecret != "" {
		asked.ClientSecret = sha256Hex([]byte(asked.ClientSecret))
	}
	r.mu.Lock()
	if in, err := r.find(request.RequestID); err == nil {
		view, repeats, registration := in.view, in.repeats(asked), in.request.RegistrationRequestID
		r.mu.Unlock()
		switch {
		case repeats && registration == asked.RegistrationRequestID:
			return view, nil
		case repeats && view.Status == protocol.BackupSignInDone:
			return r.rebind(ctx, asked)
		}
		return none, errSignInOtherRequest
	}
	r.mu.Unlock()

	app, recorded, err := backupSignInApp(s, request)
	if err != nil {
		return none, err
	}
	if path, err := backupCredentialPath(s, request.RequestID); err != nil {
		return none, signInStorageFailure(err)
	} else if _, err := os.Lstat(path); err == nil {
		return none, errors.New("This sign-in has ended. Start again with a new request ID.")
	}
	verifier, err := privateReference()
	if err != nil {
		return none, err
	}
	state, err := privateReference()
	if err != nil {
		return none, err
	}
	in := &backupSignIn{request: asked, clusterID: clusterID, recorded: recorded, state: state, answered: map[string]bool{}, answers: make(chan protocol.BackupSignInAnswer, 1),
		view: protocol.BackupSignIn{RequestID: request.RequestID, RepositoryID: request.RepositoryID, Status: protocol.BackupSignInPending,
			ExpiresAt: driveEnv.now().Add(backupSignInLife).UTC(), SignInURL: driveConsentAddress(app.ClientID, state, verifier)}}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return none, ErrPeerAgentUnavailable
	}
	if raced := r.byID[request.RequestID]; raced != nil {
		if !raced.repeats(asked) || raced.request.RegistrationRequestID != asked.RegistrationRequestID {
			return none, errSignInOtherRequest
		}
		return raced.view, nil
	}
	open := 0
	var ended []*backupSignIn
	for _, other := range r.byID {
		switch {
		case other.view.Status == protocol.BackupSignInDone: // it waits for its registration
		case !other.unfinished():
			ended = append(ended, other)
		case other.request.RepositoryID != request.RepositoryID:
			open++
		}
	}
	slices.SortFunc(ended, func(a, b *backupSignIn) int { return b.view.ExpiresAt.Compare(a.view.ExpiresAt) })
	for _, old := range ended[min(len(ended), backupSignInEnded):] {
		delete(r.byID, old.view.RequestID)
	}
	if open >= backupSignInLimit {
		return none, errors.New("Too many Google sign-ins are open. Finish or cancel one, then try again.")
	}
	for _, other := range r.byID {
		if other.unfinished() && other.request.RepositoryID == request.RepositoryID {
			other.end(protocol.BackupSignInCancelled, "", "")
		}
	}
	work, cancel := context.WithCancel(r.ctx)
	in.cancel = cancel
	r.byID[request.RequestID] = in
	r.work.Go(func() { r.run(work, in, app, verifier) })
	return in.view, nil
}

// backupSignInApp returns the Google app to sign in with and, for a registered repository, its recorded
// account and folder.
func backupSignInApp(s *Store, request protocol.BackupSignInRequest) (app driveCredential, recorded *protocol.BackupGDriveSource, err error) {
	app = driveCredential{Type: "authorized_user", ClientID: request.ClientID, ClientSecret: request.ClientSecret}
	repo, err := GetClusterBackupRepository(s, request.RepositoryID)
	switch {
	case errors.Is(err, ErrBackupRepoNotFound):
		if app.ClientID == "" {
			return app, nil, errors.New("Choose the file of your Google app first.")
		}
		return app, nil, nil
	case err != nil:
		return app, nil, signInStorageFailure(err)
	case repo.Kind != protocol.BackupRepoKindGDrive:
		return app, nil, errors.New("This repository is not on Google Drive. Choose one that is, or add a new one.")
	}
	if app.ClientID == "" {
		stored, err := ResolveBackupCredential(s, repo)
		if err != nil || json.Unmarshal([]byte(stored.Secret), &app) != nil {
			return app, nil, errors.New("Nex cannot read the Google app of this repository. Choose the app's file.")
		}
		app.RefreshToken = ""
	}
	return app, repo.GDriveSource, nil
}

func driveConsentAddress(clientID, state, verifier string) string {
	challenge := sha256.Sum256([]byte(verifier))
	return driveConsentURL + "?" + url.Values{"client_id": {clientID}, "redirect_uri": {protocol.GoogleReturnURL}, "response_type": {"code"}, "scope": {driveScope},
		// Without these two, Google gives no refresh token to an app the user approved before.
		"access_type": {"offline"}, "prompt": {"consent select_account"},
		"state": {state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"}}.Encode()
}

// BackupSignInStatus reads a sign-in.
func BackupSignInStatus(s *Store, requestID string) (protocol.BackupSignIn, error) {
	return changeBackupSignIn(s, requestID, func(*backupSignIn) error { return nil })
}

// CancelBackupSignIn ends an unfinished sign-in. A finished one stays: a registration may be on its way.
func CancelBackupSignIn(s *Store, requestID string) (protocol.BackupSignIn, error) {
	return changeBackupSignIn(s, requestID, func(in *backupSignIn) error {
		if in.unfinished() {
			in.end(protocol.BackupSignInCancelled, "", "")
		}
		return nil
	})
}

// CompleteBackupSignIn hands an answer to a sign-in that waits for one. A repeated answer changes nothing.
func CompleteBackupSignIn(s *Store, requestID string, answer protocol.BackupSignInAnswer) (protocol.BackupSignIn, error) {
	return changeBackupSignIn(s, requestID, func(in *backupSignIn) error {
		if err := answer.Valid(); err != nil {
			return err
		}
		raw, _ := json.Marshal(answer)
		digest := sha256Hex(raw)
		waitsForCode := in.view.Status == protocol.BackupSignInPending && in.view.SignInURL != ""
		switch {
		case in.answered[digest]:
			return nil
		case answer.State != "" && waitsForCode:
			if subtle.ConstantTimeCompare([]byte(answer.State), []byte(in.state)) != 1 {
				return errors.New("This answer from Google is for another sign-in. Start again.")
			}
		case answer.State == "" && in.view.Status == protocol.BackupSignInNeedsFolder:
			if answer.FolderID != "" && !slices.ContainsFunc(in.view.Folders, func(f protocol.BackupGDriveSource) bool { return f.FolderID == answer.FolderID }) {
				return errors.New("Choose one of the listed folders.")
			}
		default:
			return errors.New("This sign-in is not waiting for that answer. Check its status, or start again.")
		}
		in.answered[digest] = true
		in.view.Status, in.view.SignInURL, in.view.Folders = protocol.BackupSignInPending, "", nil
		in.answers <- answer
		return nil
	})
}

func changeBackupSignIn(s *Store, requestID string, change func(*backupSignIn) error) (protocol.BackupSignIn, error) {
	r, err := backupSignInsOf(s)
	if err != nil {
		return protocol.BackupSignIn{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	in, err := r.find(requestID)
	if err == nil {
		err = change(in)
	}
	if err != nil {
		return protocol.BackupSignIn{}, err
	}
	return in.view, nil
}

// rebind gives a finished sign-in to another registration, for a further 30 minutes. It runs on Run's
// loop, where no registration can be queued and nothing swept at the same time.
func (r *backupSignIns) rebind(ctx context.Context, request protocol.BackupSignInRequest) (view protocol.BackupSignIn, err error) {
	ran := RunOnStore(ctx, r.s, func(s *Store) {
		r.mu.Lock()
		defer r.mu.Unlock()
		var in *backupSignIn
		if in, err = r.find(request.RequestID); err != nil {
			return
		}
		if in.view.Status != protocol.BackupSignInDone {
			err = ErrBackupSignInUnknown
			return
		}
		if err = rebindBackupCredential(s, in.view.Receipt, request.RegistrationRequestID); err != nil {
			return
		}
		in.request.RegistrationRequestID = request.RegistrationRequestID
		in.view.ExpiresAt = driveEnv.now().Add(backupSignInLife).UTC()
		view = in.view
		requestReport(r.reportSoon)
	})
	if errors.Is(ran, context.DeadlineExceeded) {
		ran = errors.New("Nex Core is busy. Try again in a minute.")
	}
	return view, errors.Join(ran, err)
}

// rebindBackupCredential changes which registration may use a stored credential, under the same guard
// as RetireUnusedBackupCredential.
func rebindBackupCredential(s *Store, reference, operationID string) error {
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	backupCredentialPreparationMu.Lock()
	defer backupCredentialPreparationMu.Unlock()
	clusterSecretMu.Lock()
	defer clusterSecretMu.Unlock()
	file, err := findBackupCredential(s, reference)
	if err != nil {
		return signInStorageFailure(err)
	}
	if file == nil || !file.stored.Receipt.RetiredAt.IsZero() {
		return ErrBackupSignInUnknown
	}
	repos, err := loadClusterBackupRepositories(s)
	if err != nil {
		return signInStorageFailure(err)
	}
	if repos.Repositories[file.stored.Receipt.RepositoryID].CredentialRef == reference {
		return errors.New("The repository already uses this sign-in. To change its account access, start a new sign-in.")
	}
	unused, err := backupCredentialUnused(s, file.stored.Receipt, repos)
	if err != nil {
		return signInStorageFailure(err)
	}
	if !unused || backupCredentialPreparations[s.dir+"\x00"+reference] != 0 {
		return errors.New("Another registration is using this sign-in. Wait for it to finish.")
	}
	file.stored.Receipt.OperationID = operationID
	sealed, err := sealBackupCredential(s, file.stored)
	if err == nil {
		err = writePrivate(file.path, sealed, 0600)
	}
	if err != nil {
		return signInStorageFailure(err)
	}
	return nil
}

// run carries one sign-in from Google's code to a saved credential.
func (r *backupSignIns) run(ctx context.Context, in *backupSignIn, app driveCredential, verifier string) {
	source, receipt, err := r.signIn(ctx, in, app, verifier)
	r.mu.Lock()
	defer r.mu.Unlock()
	defer in.cancel()
	if !in.unfinished() {
		return // it was cancelled or timed out; sweep erases what was saved
	}
	if err != nil {
		failure := signInFailure(err)
		in.end(protocol.BackupSignInFailed, failure.code, failure.text)
		return
	}
	in.view.Status, in.view.Source, in.view.Receipt = protocol.BackupSignInDone, &source, receipt
	in.view.ExpiresAt = driveEnv.now().Add(backupSignInLife).UTC()
	requestReport(r.reportSoon)
}

func signInFailure(err error) backupSignInFailure {
	var failure backupSignInFailure
	var answer driveFailure
	switch {
	case errors.As(err, &failure):
		return failure
	case errors.Is(err, errDriveSignIn):
		return errSignInCode
	case errors.Is(err, errDriveClock):
		return errSignInClock
	case errors.Is(err, errDriveCertificate):
		return errSignInCertificate
	case errors.Is(err, errDriveStorageFull):
		return errSignInDriveFull
	case errors.Is(err, errDriveUnreachable), errors.Is(err, context.DeadlineExceeded):
		return errSignInUnreachable
	case errors.As(err, &answer): // only a status and Google's reason, so safe to log
		log.Printf("Google sign-in: %v", answer)
	}
	return errSignInUnfinished
}

func (in *backupSignIn) wait(ctx context.Context) (protocol.BackupSignInAnswer, error) {
	select {
	case answer := <-in.answers:
		return answer, nil
	case <-ctx.Done():
		return protocol.BackupSignInAnswer{}, ctx.Err()
	}
}

func (r *backupSignIns) signIn(ctx context.Context, in *backupSignIn, app driveCredential, verifier string) (source protocol.BackupGDriveSource, receipt string, err error) {
	answer, err := in.wait(ctx)
	switch {
	case err != nil:
		return source, "", err
	case answer.Error == "access_denied":
		return source, "", errSignInNotApproved
	case answer.Error != "":
		return source, "", errSignInRefused
	}
	credential, err := exchangeDriveCode(ctx, app, answer.Code, verifier)
	if err != nil {
		return source, "", err
	}
	client := driveClientFor("", credential)
	var about driveAbout
	if err := r.withDrive(ctx, in, app, func() (err error) { about, err = client.About(ctx); return err }); err != nil {
		return source, "", err
	}
	if driveSource(about, driveFile{ID: "any", Name: "any"}).Valid() != nil {
		return source, "", errSignInUnfinished // an account that could not be registered
	}
	if in.recorded != nil && in.recorded.AccountID != about.AccountID {
		text := "This repository uses another Google account. Sign in again with that account."
		if about.Email != "" && in.recorded.AccountEmail != "" {
			text = "You signed in as " + about.Email + ". This repository uses " + in.recorded.AccountEmail + ". Sign in again with that account."
		}
		return source, "", backupSignInFailure{"wrong_account", text}
	}
	folder, err := r.folder(ctx, in, app, client, about)
	if err != nil {
		return source, "", err
	}
	// The operator may have taken half an hour; another host can be the master by now.
	if err := signInWritable(r.s, in.clusterID); errors.Is(err, notBackupMasterError{}) {
		return source, "", errSignInMaster
	} else if err != nil {
		return source, "", err
	}
	credential.FolderID = folder.ID
	secret, err := json.Marshal(credential)
	if err != nil {
		return source, "", err
	}
	saved, err := saveBackupCredential(r.s, protocol.StorageCredentialHandoff{
		Offer: protocol.StorageCredentialOffer{RequestID: in.request.RequestID, ClusterID: in.clusterID, HostID: r.s.State.HostID, RepositoryID: in.request.RepositoryID,
			RegistrationRequestID: "backup-credential:" + protocol.BackupRepoKindGDrive + ":" + in.request.RegistrationRequestID, ExpiresAt: time.Now().Add(time.Minute)},
		Credentials: protocol.StorageCredentials{Username: about.AccountID, Secret: string(secret)}})
	if err != nil {
		return source, "", signInStorageFailure(err)
	}
	return driveSource(about, folder), saved.Receipt, nil
}

func driveSource(about driveAbout, folder driveFile) protocol.BackupGDriveSource {
	return protocol.BackupGDriveSource{AccountID: about.AccountID, AccountEmail: about.Email, FolderID: folder.ID, FolderName: folder.Name}
}

// folder finds the repository's folder. It makes one only when the operator asks for it: a missing folder
// often means the wrong Google account.
func (r *backupSignIns) folder(ctx context.Context, in *backupSignIn, app driveCredential, client *driveClient, about driveAbout) (folder driveFile, err error) {
	drive := func(step func() error) error { return r.withDrive(ctx, in, app, step) }
	if in.recorded != nil {
		err := drive(func() (err error) { folder, err = client.root(in.recorded.FolderID).Root(ctx); return err })
		if errors.Is(err, errDriveFolderGone) {
			err = errSignInFolderMissing
		}
		if driveSource(about, folder).Valid() != nil {
			folder.Name = in.recorded.FolderName // the new name could not be registered
		}
		return folder, err
	}
	var roots []driveFile
	list := func() (err error) {
		roots, err = client.Roots(ctx)
		roots = slices.DeleteFunc(roots, func(f driveFile) bool { return driveSource(about, f).Valid() != nil }) // could not be registered
		return err
	}
	named := func(f driveFile) bool { return f.Name == in.request.FolderName }
	if err := drive(list); err != nil {
		return folder, err
	}
	if i := slices.IndexFunc(roots, named); i >= 0 {
		return roots[i], nil // the oldest
	}
	r.mu.Lock()
	if in.unfinished() {
		in.view.Status = protocol.BackupSignInNeedsFolder
		for _, root := range roots {
			in.view.Folders = append(in.view.Folders, driveSource(about, root))
		}
	}
	r.mu.Unlock()
	answer, err := in.wait(ctx)
	if err != nil {
		return folder, err
	}
	if i := slices.IndexFunc(roots, func(f driveFile) bool { return f.ID == answer.FolderID }); i >= 0 {
		return roots[i], nil
	}
	var ids []string
	if err := drive(func() (err error) { ids, err = client.GenerateIDs(ctx, 1); return err }); err != nil {
		return folder, err
	}
	folder = driveFile{ID: ids[0], Name: in.request.FolderName}
	err = drive(func() error {
		_, err := client.CreateRoot(ctx, folder.ID, folder.Name)
		if errors.Is(err, errDriveExists) {
			return nil // it was made, and the reply was lost
		}
		return err
	})
	if err != nil {
		return folder, err
	}
	// Another cluster may have made one at the same moment. Both then use the oldest.
	if err := client.env.sleep(ctx, driveListingDelay); err != nil {
		return folder, err
	}
	if err := drive(list); err != nil {
		return folder, err
	}
	if i := slices.IndexFunc(roots, named); i >= 0 {
		return roots[i], nil
	}
	return folder, nil
}

// withDrive runs a step, and again later while Drive is turned off in the app's Google project. Any step
// can meet that: a project where Drive was just turned on can stop once more.
func (r *backupSignIns) withDrive(ctx context.Context, in *backupSignIn, app driveCredential, step func() error) error {
	for {
		err := step()
		off := errors.Is(err, errDriveOff)
		r.mu.Lock()
		if in.unfinished() {
			in.view.Status, in.view.EnableDriveURL = protocol.BackupSignInPending, ""
			if off {
				in.view.Status, in.view.EnableDriveURL = protocol.BackupSignInDriveOff, driveEnableURL+driveProject.FindString(app.ClientID)
			}
		}
		r.mu.Unlock()
		if !off {
			return err
		}
		if err := driveSleep(ctx, backupSignInDrivePoll); err != nil {
			return err
		}
	}
}

// exchangeDriveCode swaps the code for the credential. A code works once, so it is not tried again.
func exchangeDriveCode(ctx context.Context, app driveCredential, code, verifier string) (driveCredential, error) {
	client := driveClientFor("", app)
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "client_id": {app.ClientID},
		"client_secret": {app.ClientSecret}, "redirect_uri": {protocol.GoogleReturnURL}}
	ctx, cancel := context.WithTimeout(ctx, driveReadTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.env.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return app, errDriveUnreachable
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := client.http.Do(request)
	if err != nil {
		return app, client.connectionError(ctx, request.URL, err)
	}
	raw, err := readDriveReply(ctx, response)
	if err != nil {
		return app, err
	}
	var reply struct {
		Refresh string `json:"refresh_token"`
		Scope   string `json:"scope"`
		Error   string `json:"error"`
	}
	if json.Unmarshal(raw, &reply) != nil || response.StatusCode != http.StatusOK || reply.Scope == "" {
		switch reply.Error {
		case "invalid_grant":
			return app, errSignInCode
		case "invalid_client", "deleted_client", "unauthorized_client", "redirect_uri_mismatch":
			return app, errSignInApp
		}
		return app, newDriveFailure(response.StatusCode, reply.Error)
	}
	if !slices.Contains(strings.Fields(reply.Scope), driveScope) {
		return app, errSignInDriveAccess
	}
	if reply.Refresh == "" {
		return app, errSignInNoRefresh
	}
	app.RefreshToken = reply.Refresh
	return app, nil
}

// executeBackupSignIn answers a sign-in request the Controller relayed.
func executeBackupSignIn(ctx context.Context, s *Store, r protocol.ClusterRequest) protocol.ClusterResult {
	result := protocol.ClusterResult{RequestID: r.RequestID, HostID: r.HostID, ClusterID: r.ClusterID, ObservedAt: time.Now().UTC(), Status: "failed"}
	var view protocol.BackupSignIn
	err := r.Valid()
	switch {
	case err != nil:
	case r.ClusterID != s.State.ClusterID:
		err = notBackupMasterError{}
	case r.Action == protocol.BackupSignInStartAction:
		view, err = StartBackupSignIn(ctx, s, *r.BackupSignIn.Start)
	case r.Action == protocol.BackupSignInCompleteAction:
		view, err = CompleteBackupSignIn(s, r.BackupSignIn.RequestID, *r.BackupSignIn.Answer)
	default:
		view, err = CancelBackupSignIn(s, r.BackupSignIn.RequestID)
	}
	if errors.Is(err, ErrPeerAgentUnavailable) {
		err = errors.New("Nex Core is starting. Try again in a minute.")
	}
	if err != nil {
		result.Error = resultError(err.Error())
		return result
	}
	result.BackupSignIn, result.Status = &view, "succeeded"
	return result
}

func serveBackupSignIn(w http.ResponseWriter, r *http.Request, s *Store) {
	view, err := BackupSignInStatus(s, r.URL.Query().Get("request_id"))
	switch {
	case errors.Is(err, ErrBackupSignInUnknown):
		http.Error(w, err.Error(), http.StatusNotFound)
	case err != nil:
		http.Error(w, "sign-in status unavailable", http.StatusServiceUnavailable)
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(view)
	}
}
