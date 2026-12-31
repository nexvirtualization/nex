// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

const (
	BackupSignInStartAction    = "backup-sign-in-start"
	BackupSignInCompleteAction = "backup-sign-in-complete"
	BackupSignInCancelAction   = "backup-sign-in-cancel"

	// GoogleReturnURL is where Google sends the operator back. It is the one redirect address of
	// the operator's Google app, so it must match exactly, with the final slash.
	GoogleReturnURL = "https://nexvirtualization.com/google/"
	// BackupGDriveFolder is the Drive folder used when the operator names none.
	BackupGDriveFolder = "Nex Backups"
	// BackupGDriveFolderLimit is in characters, as in the API contract.
	BackupGDriveFolderLimit = 255

	BackupSignInPending     = "pending"
	BackupSignInDriveOff    = "drive_off"
	BackupSignInNeedsFolder = "needs_folder"
	BackupSignInDone        = "done"
	BackupSignInFailed      = "failed"
	BackupSignInExpired     = "expired"
	BackupSignInCancelled   = "cancelled"

	// BackupSignInUnknown is Core's answer about a sign-in it does not hold.
	BackupSignInUnknown = "This sign-in is no longer open. Start again."
)

// BackupSignInRequest starts a Google sign-in for a new repository, or for a registered one to
// sign in again. RegistrationRequestID is the registration that will use the result.
type BackupSignInRequest struct {
	RequestID             string `json:"request_id"`
	RegistrationRequestID string `json:"registration_request_id"`
	RepositoryID          string `json:"repository_id"`
	FolderName            string `json:"folder_name,omitempty"`
	// ClientID and ClientSecret are the operator's Google app. A registered repository can leave
	// both out to use the app it already has.
	ClientID     string `json:"client_id,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
}

var (
	googleClientID     = regexp.MustCompile(`^[0-9]{1,32}(-[a-z0-9_]{1,128})?\.apps\.googleusercontent\.com$`)
	googlePrintable    = regexp.MustCompile(`^[!-~]+$`)
	errBackupGoogleApp = errors.New("This is not the file of a Google web app. Download it from Google again.")
)

func (r BackupSignInRequest) Valid() error {
	if !ValidSnapshotOperationID(r.RequestID) || !ValidSnapshotOperationID(r.RegistrationRequestID) || !ValidSnapshotOperationID(r.RepositoryID) {
		return errors.New("The sign-in needs a request ID, a registration request ID and a repository ID.")
	}
	if r.FolderName != "" && (strings.TrimSpace(r.FolderName) != r.FolderName || !validBackupGDriveFolder(r.FolderName)) {
		return errors.New("Enter a folder name of up to 255 characters.")
	}
	if r.ClientID == "" && r.ClientSecret == "" {
		return nil
	}
	if !googleClientID.MatchString(r.ClientID) || len(r.ClientSecret) > 256 || !googlePrintable.MatchString(r.ClientSecret) {
		return errBackupGoogleApp
	}
	return nil
}

// BackupSignInAnswer is one answer to a sign-in: what the return page received from Google, or
// the operator's choice of folder.
type BackupSignInAnswer struct {
	Code         string `json:"code,omitempty"`
	State        string `json:"state,omitempty"`
	Error        string `json:"error,omitempty"` // Google's error code, with State
	CreateFolder bool   `json:"create_folder,omitempty"`
	FolderID     string `json:"folder_id,omitempty"` // one of BackupSignIn.Folders
}

func (a BackupSignInAnswer) Valid() error {
	answers := 0
	for _, given := range []bool{a.Code != "", a.Error != "", a.CreateFolder, a.FolderID != ""} {
		if given {
			answers++
		}
	}
	fromGoogle := a.Code != "" || a.Error != ""
	if answers != 1 || fromGoogle != (a.State != "") || len(a.Code) > 2048 || len(a.State) > 128 || len(a.Error) > 256 ||
		fromGoogle && !googlePrintable.MatchString(a.Code+a.Error+a.State) || a.FolderID != "" && !validGoogleID(a.FolderID) {
		return errors.New("Send one answer: the code or error from Google with its state, or a folder choice.")
	}
	return nil
}

// BackupSignIn is a sign-in as its operator sees it. Core keeps it in memory only.
type BackupSignIn struct {
	RequestID    string `json:"request_id"`
	RepositoryID string `json:"repository_id"`
	Status       string `json:"status"`
	// SignInURL is Google's page for the operator, while Core waits for the code.
	SignInURL string `json:"sign_in_url,omitempty"`
	// EnableDriveURL is Google's page that turns Drive on for the app's project, when drive_off.
	EnableDriveURL string `json:"enable_drive_url,omitempty"`
	// Folders are the account's Nex folders with other names, when needs_folder.
	Folders   []BackupGDriveSource `json:"folders,omitempty"`
	ExpiresAt time.Time            `json:"expires_at"`
	// Source and Receipt are what the registration needs, when done. Receipt is its credential_ref.
	Source    *BackupGDriveSource `json:"source,omitempty"`
	Receipt   string              `json:"receipt,omitempty"`
	ErrorCode string              `json:"error_code,omitempty"`
	Error     string              `json:"error,omitempty"`
}

// BackupSignInCall is the body of the backup-sign-in-* cluster requests. Controller keeps no copy.
type BackupSignInCall struct {
	Start     *BackupSignInRequest `json:"start,omitempty"`
	RequestID string               `json:"request_id,omitempty"` // the sign-in to complete or cancel
	Answer    *BackupSignInAnswer  `json:"answer,omitempty"`
}

func (c BackupSignInCall) Valid(action string) error {
	switch {
	case action == BackupSignInStartAction && c.Start != nil && c.RequestID == "" && c.Answer == nil:
		return c.Start.Valid()
	case action == BackupSignInCompleteAction && c.Start == nil && ValidSnapshotOperationID(c.RequestID) && c.Answer != nil:
		return c.Answer.Valid()
	case action == BackupSignInCancelAction && c.Start == nil && ValidSnapshotOperationID(c.RequestID) && c.Answer == nil:
		return nil
	}
	return errors.New("This sign-in request is incomplete. Start the sign-in again.")
}
