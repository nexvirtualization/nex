// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"encoding/json"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

const testGoogleApp = "123456789012-example.apps.googleusercontent.com"

func TestBackupSignInRequestValidation(t *testing.T) {
	valid := BackupSignInRequest{RequestID: "sign-in-1", RegistrationRequestID: "register-1", RepositoryID: "repo-1",
		FolderName: "Lab's backups", ClientID: testGoogleApp, ClientSecret: "fake-client-secret"}
	for name, c := range map[string]struct {
		change func(*BackupSignInRequest)
		valid  bool
	}{
		"complete":               {func(*BackupSignInRequest) {}, true},
		"stored app":             {func(r *BackupSignInRequest) { r.ClientID, r.ClientSecret, r.FolderName = "", "", "" }, true},
		"no request":             {func(r *BackupSignInRequest) { r.RequestID = "" }, false},
		"no registration":        {func(r *BackupSignInRequest) { r.RegistrationRequestID = "" }, false},
		"no repository":          {func(r *BackupSignInRequest) { r.RepositoryID = "a/b" }, false},
		"ID without its secret":  {func(r *BackupSignInRequest) { r.ClientSecret = "" }, false},
		"secret without its ID":  {func(r *BackupSignInRequest) { r.ClientID = "" }, false},
		"another kind of client": {func(r *BackupSignInRequest) { r.ClientID = "example@fake.iam.example.com" }, false},
		"secret with a line end": {func(r *BackupSignInRequest) { r.ClientSecret = "fake\nsecret" }, false},
		"folder of spaces":       {func(r *BackupSignInRequest) { r.FolderName = "  " }, false},
		"255 characters":         {func(r *BackupSignInRequest) { r.FolderName = strings.Repeat("ф", 255) }, true},
		"256 characters":         {func(r *BackupSignInRequest) { r.FolderName = strings.Repeat("ф", 256) }, false},
	} {
		request := valid
		c.change(&request)
		err := request.Valid()
		if (err == nil) != c.valid {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "fake") {
			t.Errorf("%s: the error repeats the input: %v", name, err)
		}
	}
}

func TestBackupSignInAnswerIsExactlyOne(t *testing.T) {
	for name, c := range map[string]struct {
		answer BackupSignInAnswer
		valid  bool
	}{
		"code":                   {BackupSignInAnswer{Code: "4/fake-code", State: "fake-state"}, true},
		"refusal":                {BackupSignInAnswer{Error: "access_denied", State: "fake-state"}, true},
		"new folder":             {BackupSignInAnswer{CreateFolder: true}, true},
		"chosen folder":          {BackupSignInAnswer{FolderID: "fake-folder_1"}, true},
		"nothing":                {BackupSignInAnswer{}, false},
		"code without state":     {BackupSignInAnswer{Code: "4/fake-code"}, false},
		"error without state":    {BackupSignInAnswer{Error: "access_denied"}, false},
		"state alone":            {BackupSignInAnswer{State: "fake-state"}, false},
		"code and error":         {BackupSignInAnswer{Code: "c", Error: "e", State: "s"}, false},
		"code and folder":        {BackupSignInAnswer{Code: "c", State: "s", CreateFolder: true}, false},
		"two folder choices":     {BackupSignInAnswer{CreateFolder: true, FolderID: "f"}, false},
		"folder with state":      {BackupSignInAnswer{CreateFolder: true, State: "s"}, false},
		"folder that is a path":  {BackupSignInAnswer{FolderID: "a/b"}, false},
		"code with a line end":   {BackupSignInAnswer{Code: "a\nb", State: "s"}, false},
		"very long pasted value": {BackupSignInAnswer{Code: strings.Repeat("a", 2049), State: "s"}, false},
	} {
		if err := c.answer.Valid(); (err == nil) != c.valid {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A sign-in travels alone: the relay body belongs to the sign-in actions and nothing rides with it.
func TestClusterRequestCarriesOneBackupSignInCall(t *testing.T) {
	start := &BackupSignInCall{Start: &BackupSignInRequest{RequestID: "sign-in-1", RegistrationRequestID: "register-1", RepositoryID: "repo-1"}}
	for name, c := range map[string]struct {
		request ClusterRequest
		valid   bool
	}{
		"start":             {ClusterRequest{Action: BackupSignInStartAction, BackupSignIn: start}, true},
		"complete":          {ClusterRequest{Action: BackupSignInCompleteAction, BackupSignIn: &BackupSignInCall{RequestID: "sign-in-1", Answer: &BackupSignInAnswer{CreateFolder: true}}}, true},
		"cancel":            {ClusterRequest{Action: BackupSignInCancelAction, BackupSignIn: &BackupSignInCall{RequestID: "sign-in-1"}}, true},
		"no body":           {ClusterRequest{Action: BackupSignInStartAction}, false},
		"another action":    {ClusterRequest{Action: "invite", BackupSignIn: start}, false},
		"start as complete": {ClusterRequest{Action: BackupSignInCompleteAction, BackupSignIn: start}, false},
		"with a member":     {ClusterRequest{Action: BackupSignInStartAction, BackupSignIn: start, MemberHostID: "host-b"}, false},
		"with another body": {ClusterRequest{Action: BackupSignInStartAction, BackupSignIn: start, Apps: &AppsQuery{}}, false},
	} {
		c.request.RequestID, c.request.ClusterID, c.request.HostID = "relay-1", "cluster-1", "host-a"
		if err := c.request.Valid(); (err == nil) != c.valid {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The registration takes every folder name a sign-in takes, counted the same way.
func TestBackupGDriveSourceFolderName(t *testing.T) {
	for name, valid := range map[string]bool{strings.Repeat("ф", 255): true, strings.Repeat("ф", 256): false, "two\nlines": false, " ": false, "": false, "\xff": false} {
		source := BackupGDriveSource{AccountID: "account-1", FolderID: "folder-1", FolderName: name}
		repo := BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Drive", Kind: BackupRepoKindGDrive, CredentialRef: "credential-1", GDriveSource: &source}
		if (source.Valid() == nil) != valid || (repo.Valid() == nil) != valid {
			t.Errorf("%.10q (%d bytes): %v, %v", name, len(name), source.Valid(), repo.Valid())
		}
	}
}

type signInSchema struct {
	Properties map[string]struct {
		Const     any    `json:"const"`
		MinLength int    `json:"minLength"`
		MaxLength int    `json:"maxLength"`
		Pattern   string `json:"pattern"`
	} `json:"properties"`
	OneOf []struct {
		Required      []string `json:"required"`
		MaxProperties int      `json:"maxProperties"`
	} `json:"oneOf"`
}

func signInSchemas(t *testing.T, contract string) map[string]signInSchema {
	t.Helper()
	raw, err := os.ReadFile("../../docs/api/" + contract)
	if err != nil {
		t.Fatal(err)
	}
	var api struct {
		Components struct {
			Schemas map[string]signInSchema `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &api); err != nil {
		t.Fatal(err)
	}
	return api.Components.Schemas
}

func (s signInSchema) accepts(body map[string]any) bool {
	for name, value := range body {
		property, known := s.Properties[name]
		text, isText := value.(string)
		if !known || property.Const != nil && value != property.Const || isText && (utf8.RuneCountInString(text) < property.MinLength ||
			property.MaxLength > 0 && utf8.RuneCountInString(text) > property.MaxLength || !regexp.MustCompile(property.Pattern).MatchString(text)) {
			return false
		}
	}
	matches := 0
	for _, answer := range s.OneOf {
		missing := slices.ContainsFunc(answer.Required, func(name string) bool { _, ok := body[name]; return !ok })
		if !missing && (answer.MaxProperties == 0 || len(body) <= answer.MaxProperties) {
			matches++
		}
	}
	return matches == 1
}

// A generated client may rely on the contract alone, so it and Valid must refuse the same answers.
func TestBackupSignInAnswerContract(t *testing.T) {
	values := map[string][]any{
		"code": {"4/fake-code", "", "a\nb", strings.Repeat("a", 2048), strings.Repeat("a", 2049)}, "state": {"fake-state", "", "a b", strings.Repeat("a", 129)},
		"error": {"access_denied", "", strings.Repeat("a", 257)}, "create_folder": {true, false}, "folder_id": {"fake-folder_1", "", "a/b", strings.Repeat("a", 129)},
	}
	bodies := []map[string]any{{}}
	for _, name := range slices.Sorted(maps.Keys(values)) {
		for _, body := range slices.Clone(bodies) {
			for _, value := range values[name] {
				next := maps.Clone(body)
				next[name] = value
				bodies = append(bodies, next)
			}
		}
	}
	for _, contract := range []string{"openapi.json", "local-openapi.json"} {
		schema := signInSchemas(t, contract)["BackupSignInAnswer"]
		accepted := 0
		for _, body := range bodies {
			raw, _ := json.Marshal(body)
			var answer BackupSignInAnswer
			if err := json.Unmarshal(raw, &answer); err != nil {
				t.Fatal(err)
			}
			// An empty value next to an answer means the same as none to Valid; a client has no reason to send it.
			empty := slices.ContainsFunc(slices.Collect(maps.Values(body)), func(value any) bool { return value == "" || value == false })
			got, want := schema.accepts(body), answer.Valid() == nil
			if got && !want || want && !got && !empty {
				t.Errorf("%s: %.120s: contract %v, Valid %v", contract, raw, got, want)
			}
			if got {
				accepted++
			}
		}
		if accepted != 5 { // two codes, one error, a new folder, a chosen one
			t.Errorf("%s accepts %d of the answers", contract, accepted)
		}
	}
}

func TestDriveFolderNameContract(t *testing.T) {
	for contract, schemas := range map[string][]string{"openapi.json": {"BackupSignInRequest", "BackupGDriveSource"},
		"local-openapi.json": {"BackupSignInRequest", "BackupGDriveSource"}, "peer-openapi.json": {"BackupGDriveSource"}} {
		for _, name := range schemas {
			if limit := signInSchemas(t, contract)[name].Properties["folder_name"].MaxLength; limit != BackupGDriveFolderLimit {
				t.Errorf("%s: %s allows %d characters", contract, name, limit)
			}
		}
	}
}
