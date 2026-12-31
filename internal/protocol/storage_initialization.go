// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"strings"
)

// StorageInitializationRequest is the operator's confirmation that Core may erase an
// iSCSI LUN and write a new shared LVM repository on it.
type StorageInitializationRequest struct {
	ExpectedSizeBytes uint64 `json:"expected_size_bytes"`
	Confirmation      string `json:"confirmation"`
}

// StorageInitializationResult exposes Core's durable initialization intent after Controller replacement.
// It omits credentials and destructive confirmation; observing it grants no write authority.
type StorageInitializationResult struct {
	OperationID       string        `json:"operation_id"`
	ClusterID         string        `json:"cluster_id"`
	HostID            string        `json:"host_id"`
	Name              string        `json:"name"`
	Status            string        `json:"status"`
	Error             string        `json:"error,omitempty"`
	Stage             string        `json:"stage,omitempty"`
	Source            StorageSource `json:"source"`
	ExpectedSizeBytes uint64        `json:"expected_size_bytes"`
}

func (r StorageInitializationResult) Valid() error {
	if !storageOpaqueID.MatchString(r.OperationID) || !storageOpaqueID.MatchString(r.ClusterID) || !storageOpaqueID.MatchString(r.HostID) ||
		strings.TrimSpace(r.Name) == "" || len(r.Name) > 200 || strings.ContainsAny(r.Name, "\r\n\x00") || len(r.Error) > 4096 || r.ExpectedSizeBytes == 0 {
		return errors.New("storage initialization identity or result is invalid")
	}
	if r.Status != "pending" && r.Status != "needs_attention" && r.Status != "failed" {
		return errors.New("storage initialization status is invalid")
	}
	if r.Stage != "" && r.Stage != "validating" && r.Stage != "initializing" {
		return errors.New("storage initialization stage is invalid")
	}
	if r.Source.ISCSI == nil {
		return errors.New("initializing needs a Shared iSCSI LUN")
	}
	source := r.Source
	iscsi := *source.ISCSI
	if iscsi.VolumeGroup == "" {
		iscsi.VolumeGroup = "nex_00000000000000000000000000000000"
	}
	source.ISCSI = &iscsi
	return validateStorageRegistration(StorageRegistration{Kind: StorageKindISCSI, Source: source}, true, false, r.Status == "failed" && r.Stage == "validating")
}

// ValidateStorageRegistrationRequest checks a new repository as the Controller relays it and
// Core accepts it. A shared LVM repository exists only through a LUN initialization or an
// import of the volume group already on the LUN.
func ValidateStorageRegistrationRequest(s StorageRegistration, i *StorageInitializationRequest, imp *StorageImportRequest) error {
	if i != nil && imp != nil {
		return errors.New("a LUN is either initialized or imported, not both")
	}
	if i != nil {
		return i.Valid(s)
	}
	if imp != nil {
		return imp.Valid(s)
	}
	if s.ID == "" && IsSharedLVM(s) {
		return errors.New("Shared iSCSI storage is added only by initializing or importing a LUN")
	}
	return ValidateStorageRegistration(s, true)
}

// Valid checks a confirmed LUN initialization. Core generates the volume group name.
func (i StorageInitializationRequest) Valid(s StorageRegistration) error {
	return i.valid(s, false)
}

// ValidRecordedFailure validates only a historical initialization that failed before
// LUN writes began. It preserves formerly admitted target names as diagnostic evidence,
// never as permission to initialize or retry a LUN.
func (i StorageInitializationRequest) ValidRecordedFailure(s StorageRegistration) error {
	return i.valid(s, true)
}

func (i StorageInitializationRequest) valid(s StorageRegistration, failedInitialization bool) error {
	v := s.Source.ISCSI
	if i.ExpectedSizeBytes == 0 || v == nil || i.Confirmation != "INITIALIZE "+v.WWID {
		return errors.New("initialization needs the exact LUN size and WWID confirmation")
	}
	copy := *v
	if s.ID != "" || v.VolumeGroup != "" {
		return errors.New("initialization creates a new repository; Core names its volume group")
	}
	copy.VolumeGroup = "nex_00000000000000000000000000000000"
	s.Source.ISCSI = &copy
	return validateStorageRegistration(s, true, false, failedInitialization)
}
