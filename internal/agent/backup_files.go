// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// serveBackupFiles answers the Controller's read-only repository explorer: one page of a
// folder exactly as stored, or with read=1 one file's entry and, for a small Nex file, its
// content. It is written on List and Read, so it behaves the same on every kind.
func serveBackupFiles(w http.ResponseWriter, r *http.Request, s *Store) {
	if s == nil {
		http.Error(w, "backup repository unavailable", http.StatusServiceUnavailable)
		return
	}
	query := r.URL.Query()
	page, err := queryBackupFiles(r.Context(), s, query.Get("repository_id"), query.Get("path"), query.Get("after"), query.Get("read"))
	switch {
	case errors.Is(err, ErrBackupInvalid):
		http.Error(w, "invalid request", http.StatusBadRequest)
	case errors.Is(err, os.ErrNotExist), errors.Is(err, ErrBackupRepoNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	case errors.Is(err, errBackupRepositoryBusy):
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "this repository is busy; try again in a moment"})
	case errors.Is(err, ErrBackupConflict):
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
	case err != nil:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "the host cannot reach the backup repository"})
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(page)
	}
}

func queryBackupFiles(ctx context.Context, s *Store, repositoryID, dir, after, read string) (protocol.BackupFilesPage, error) {
	if !protocol.ValidSnapshotOperationID(repositoryID) || !protocol.ValidBackupExplorerPath(dir) ||
		after != "" && !protocol.ValidBackupExplorerName(after) || read != "" && read != "1" ||
		read == "1" && (dir == "" || after != "") {
		return protocol.BackupFilesPage{}, ErrBackupInvalid
	}
	if _, err := Membership(s); err != nil {
		return protocol.BackupFilesPage{}, ErrBackupUnavailable
	}
	repo, backend, err := answeringBackupRepository(ctx, s, repositoryID)
	if err != nil {
		return protocol.BackupFilesPage{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, orphanSizingBudget)
	defer cancel()
	page := protocol.BackupFilesPage{RepositoryID: repositoryID, Path: dir, Kind: repo.Kind, Entries: []protocol.BackupFileEntry{}}
	if read == "1" {
		return readBackupFile(ctx, backend, page)
	}
	return listBackupFiles(ctx, backend, page, after)
}

// listBackupFiles returns the page of page.Path's entries named after after. S3 can list a folder
// and an object of one name; a page never ends between them, as the next page starts past the name.
func listBackupFiles(ctx context.Context, backend backupRepositoryStorage, page protocol.BackupFilesPage, after string) (protocol.BackupFilesPage, error) {
	entries, err := backend.List(ctx, page.Path)
	if err != nil {
		return protocol.BackupFilesPage{}, err
	}
	for _, entry := range entries {
		// A name no explorer path can address is not shown.
		if entry.Name <= after || !protocol.ValidBackupExplorerName(entry.Name) {
			continue
		}
		if len(page.Entries) == protocol.BackupExplorerPageSize {
			if last := len(page.Entries) - 1; page.Entries[last].Name == entry.Name {
				page.Entries = page.Entries[:last]
			}
			page.Next = page.Entries[len(page.Entries)-1].Name
			break
		}
		page.Entries = append(page.Entries, entry)
	}
	return page, nil
}

// readBackupFile returns the entry of the file at page.Path, taken from its folder's listing,
// and the content only of a regular Nex file within the read limit; other data is never read.
func readBackupFile(ctx context.Context, backend backupRepositoryStorage, page protocol.BackupFilesPage) (protocol.BackupFilesPage, error) {
	dir, name := path.Split(page.Path)
	entries, err := backend.List(ctx, strings.TrimSuffix(dir, "/"))
	if err != nil {
		return protocol.BackupFilesPage{}, err
	}
	folder := false
	for _, entry := range entries {
		if entry.Name != name {
			continue
		}
		// On S3 a folder can share an object's name; only the object is read.
		if entry.Type == protocol.BackupFileDir {
			folder = true
			continue
		}
		page.Entries = append(page.Entries, entry)
		if entry.Type == protocol.BackupFileFile && protocol.BackupExplorerNexFile(name) && entry.Size <= protocol.BackupExplorerReadLimit {
			raw, err := backend.Read(ctx, page.Path, protocol.BackupExplorerReadLimit)
			if err != nil {
				return protocol.BackupFilesPage{}, err
			}
			segments := strings.Split(page.Path, "/")
			if redacted, ok := redactBackupManifest(raw, len(segments) > 3 && segments[2] == protocol.BackupLayoutApps); ok {
				content := string(redacted)
				page.Content = &content
			} else {
				page.Withheld = "Nex cannot read this file to hide application passwords, so it shows the size only."
			}
		}
		return page, nil
	}
	if folder {
		return protocol.BackupFilesPage{}, ErrBackupInvalid
	}
	return protocol.BackupFilesPage{}, os.ErrNotExist
}

// redactBackupManifest blanks the password answers of the application record in a manifest,
// or in the manifest copy a control record keeps (JSON, or base64 in delete intents), so
// passwords stay in the repository and in Core. Content that does not parse is returned
// unchanged, except where it may hold an application's passwords: anywhere in an application
// tree (app), or as a control record's manifest copy. Then ok is false and nothing is served.
func redactBackupManifest(raw []byte, app bool) (redacted []byte, ok bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return raw, !app
	}
	changed := false
	if record, found := fields["app"]; found {
		var application protocol.Application
		withheld := []byte("null") // a record that does not decode is withheld whole
		if json.Unmarshal(record, &application) == nil {
			withheld, _ = json.Marshal(appsRedacted(application))
		}
		fields["app"], changed = withheld, true
	}
	if inner, found := fields["manifest"]; found {
		var encoded []byte
		if json.Unmarshal(inner, &encoded) != nil {
			encoded = inner // a JSON copy (S3 records) rather than base64
		}
		copied, ok := redactBackupManifest(encoded, true)
		if !ok {
			return nil, false
		}
		if !bytes.Equal(copied, encoded) {
			if bytes.Equal(encoded, inner) {
				fields["manifest"] = copied
			} else {
				fields["manifest"], _ = json.Marshal(copied)
			}
			changed = true
		}
	}
	if !changed {
		return raw, true
	}
	out, _ := json.Marshal(fields)
	return out, true
}

// answeringBackupRepository is the repository a read on this host uses, and its storage, once its
// mount answers: this host's registration, or on first use the replica's, adopted. A hung mount
// is refused here, before any read of it can block.
func answeringBackupRepository(ctx context.Context, s *Store, repositoryID string) (protocol.BackupRepository, backupRepositoryStorage, error) {
	repo, err := adoptBackupRepository(ctx, s, repositoryID)
	if err != nil {
		return repo, nil, err
	}
	backend, err := openBackupRepositoryStorage(s, repo)
	if err == nil {
		err = backupRepositoryAnswers(backend)
	}
	return repo, backend, err
}
