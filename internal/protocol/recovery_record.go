// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"encoding/json"
	"errors"
	"time"
)

// A local or ZFS repository keeps its recovery record on the host it is attached to, but the
// cluster master builds every record entry and reads every record. These peer steps carry that
// work to the owning host over pinned mutual TLS: the master asks the owner to write or read the
// record of its repository, or to check the files a recorded VM needs. A member asks the master
// whether another host still reports a repository ID it is importing, or to drop from the record a VM
// waiting to be recovered whose files the operator deletes.

// Steps of the recovery record peer route. Write, read and files-check are sent by the cluster master
// to the owning host; claim-check and vm-discard are sent by a member to the cluster master.
const (
	RecoveryRecordWrite = "recovery-record-write"
	RecoveryRecordRead  = "recovery-record-read"
	RecoveryFilesCheck  = "recovery-files-check"
	RecoveryClaimCheck  = "recovery-claim-check"
	RecoveryVMDiscard   = "recovery-vm-discard"
)

// RecoveryRecordStepLimit bounds one step's request and reply body.
const RecoveryRecordStepLimit = 64 << 20

// RecoveryFilesCheckMax bounds the paths of one files check.
const RecoveryFilesCheckMax = 4096

// RecoveryRecordStep is one step. Generation is the registration generation the master built
// the step against; the owner refuses a step for another generation. Record is the complete
// record the owner writes (a vmhost.SharedLVMManifest, every file path root-relative). Paths are
// root-relative record paths whose presence the owner checks, and LockPaths the root-relative
// disk paths it probes for a qemu-img lock. Identity is, for a claim check, the backing identity
// the importing host observed: only a host reporting the same ID over the same pool, dataset or
// filesystem claims it, so the other hosts of a cluster-scoped ZFS repository never do. Fresh is
// true for a write the master built without a record to start from: the owner refuses it when it can
// read one, which may list VMs the write leaves out. VMID is, for a discard, the waiting VM.
type RecoveryRecordStep struct {
	Step       string           `json:"step"`
	ClusterID  string           `json:"cluster_id"`
	StorageID  string           `json:"storage_id"`
	Generation uint64           `json:"generation,omitempty"`
	Record     json.RawMessage  `json:"record,omitempty"`
	Paths      []string         `json:"paths,omitempty"`
	LockPaths  []string         `json:"lock_paths,omitempty"`
	Identity   *StorageIdentity `json:"identity,omitempty"`
	Fresh      bool             `json:"fresh,omitempty"`
	VMID       string           `json:"vm_id,omitempty"`
}

// Valid checks the step's shape; the owner still checks everything against its registration.
func (r RecoveryRecordStep) Valid() error {
	// A claim check before a forced pool import names no repository yet, only the pool.
	poolOnly := r.Step == RecoveryClaimCheck && r.StorageID == "" && r.Identity != nil && r.Identity.ZFS != nil && r.Identity.ZFS.PoolGUID != ""
	if !storageOpaqueID.MatchString(r.ClusterID) || !poolOnly && !storageOpaqueID.MatchString(r.StorageID) {
		return errors.New("a recovery record step names its cluster and repository")
	}
	files := len(r.Paths) != 0 || len(r.LockPaths) != 0
	if (r.Identity != nil) != (r.Step == RecoveryClaimCheck) || r.Identity != nil && r.Identity.Local == nil && r.Identity.ZFS == nil {
		return errors.New("a recovery claim check names the backing identity of the local or ZFS storage, and only it does")
	}
	if (r.VMID != "") != (r.Step == RecoveryVMDiscard) {
		return errors.New("a recovery VM discard names the VM, and only it does")
	}
	switch r.Step {
	case RecoveryRecordWrite:
		if r.Generation == 0 || len(r.Record) == 0 || files {
			return errors.New("a recovery record write carries the registration generation and the record only")
		}
	case RecoveryRecordRead, RecoveryVMDiscard:
		if r.Generation == 0 || len(r.Record) != 0 || files {
			return errors.New("a recovery record read or VM discard carries the registration generation only")
		}
	case RecoveryFilesCheck:
		if r.Generation == 0 || len(r.Record) != 0 || !files || len(r.Paths) > RecoveryFilesCheckMax || len(r.LockPaths) > RecoveryFilesCheckMax {
			return errors.New("a recovery files check carries the registration generation and at most 4096 paths")
		}
	case RecoveryClaimCheck:
		if r.Generation != 0 || len(r.Record) != 0 || files {
			return errors.New("a recovery claim check names the cluster, the repository and its identity only")
		}
	default:
		return errors.New("unknown recovery record step")
	}
	return nil
}

// RecoveryRecordReceipt is the owner's answer to a write: the record is durable on its
// repository. SHA256 is the digest of the Record bytes the master sent.
type RecoveryRecordReceipt struct {
	WrittenAt time.Time `json:"written_at"`
	VMs       int       `json:"vms"`
	SHA256    string    `json:"sha256"`
}

// RecoveryRecordReadReply is the owner's reading of its record. Status is a RecoveryRecord*
// verdict (ok, missing, corrupt, incompatible or unreachable); Detail is Core's sentence for any
// verdict but ok, and Record the record itself when Status is ok. Replaceable is true for a corrupt
// record proven the repository's own, which the next write replaces, and Foreign for one that is
// another repository's. A corrupt record with neither may be anyone's.
type RecoveryRecordReadReply struct {
	Status      string          `json:"status"`
	Detail      string          `json:"detail,omitempty"`
	Record      json.RawMessage `json:"record,omitempty"`
	Replaceable bool            `json:"replaceable,omitempty"`
	Foreign     bool            `json:"foreign,omitempty"`
}

// RecoveryFilesReply is the owner's files check: the requested paths that are missing, and one
// check per probed disk, as a recovery preflight shows it.
type RecoveryFilesReply struct {
	Missing []string        `json:"missing,omitempty"`
	Checks  []RecoveryCheck `json:"checks,omitempty"`
}

// RecoveryClaimReply is the master's answer to a claim check: the other host that reports the
// repository ID, if any, and whether it answers on the cluster port. An import goes ahead only
// when HostID is empty or Answers is false, or when Unchecked is true and the operator confirmed that
// the host is powered off: the master had no way to look for it, so it may be running and Answers
// is true.
type RecoveryClaimReply struct {
	HostID    string `json:"host_id,omitempty"`
	HostName  string `json:"host_name,omitempty"`
	Answers   bool   `json:"answers,omitempty"`
	Unchecked bool   `json:"unchecked,omitempty"`
}
