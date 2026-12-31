// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"path"
	"strings"
)

const AppsRequestFiles = "apps-files"
const AppFileBytesLimit = 256 << 10
const AppFileEntriesLimit = 1000

// AppFilesRequest addresses a declared persistent storage variable, never a host path.
// Content is base64 in JSON (Go's []byte encoding). Identities come from list/read.
type AppFilesRequest struct {
	ExpectedRevision    uint64 `json:"expected_revision,omitempty"`
	Operation           string `json:"operation"`
	Volume              string `json:"volume,omitempty"`
	Path                string `json:"path,omitempty"`
	Destination         string `json:"destination,omitempty"`
	Content             []byte `json:"content,omitempty"`
	Overwrite           bool   `json:"overwrite,omitempty"`
	Identity            string `json:"identity,omitempty"`
	DestinationIdentity string `json:"destination_identity,omitempty"`
}

type AppFilesResult struct {
	Volumes  []string           `json:"volumes,omitempty"`
	Entries  []StorageFileEntry `json:"entries,omitempty"`
	Content  []byte             `json:"content,omitempty"`
	Identity string             `json:"identity,omitempty"`
}

func (q AppFilesRequest) Valid() error {
	safe := func(s string) bool {
		return len(s) <= 1024 && !strings.ContainsAny(s, "\\\x00") && !strings.HasPrefix(s, "/") && (s == "" || path.Clean(s) == s && s != "." && s != ".." && !strings.HasPrefix(s, "../"))
	}
	if !safe(q.Path) || !safe(q.Destination) || len(q.Volume) > 128 || strings.ContainsAny(q.Volume, "/\\\x00") || len(q.Content) > AppFileBytesLimit || len(q.Identity) > 128 || len(q.DestinationIdentity) > 128 {
		return errors.New("the path is not valid or the file is too large")
	}
	if q.Operation == "volumes" {
		if q.Volume != "" || q.Path != "" {
			return errors.New("volumes takes no path")
		}
		return nil
	}
	if !appVariable.MatchString(q.Volume) {
		return errors.New("choose one of the application's storage folders")
	}
	switch q.Operation {
	case "list":
	case "read", "download":
		if q.Path == "" {
			return errors.New("a file is required")
		}
	case "mkdir", "write", "upload", "delete", "rename", "copy", "move":
		if q.Path == "" {
			return errors.New("the top folder of the storage cannot be changed")
		}
		if (q.Operation == "delete" || q.Operation == "rename" || q.Operation == "move" || q.Operation == "copy") && q.Identity == "" {
			return errors.New("the file details are missing; refresh the file list and try again")
		}
		if q.Operation == "rename" || q.Operation == "copy" || q.Operation == "move" {
			if q.Destination == "" || q.Destination == q.Path {
				return errors.New("choose a different destination")
			}
		}
	default:
		return errors.New("unknown application file operation")
	}
	if q.Overwrite != (q.DestinationIdentity != "") {
		return errors.New("the existing file details are missing; refresh the file list and try again")
	}
	if len(q.Content) > 0 && q.Operation != "write" && q.Operation != "upload" {
		return errors.New("content is only accepted for write or upload")
	}
	return nil
}
