// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type JournalEntry struct {
	AfterOperationID string `json:"after_operation_id,omitempty"`
	Order            uint64 `json:"order,omitempty"`
	// OrderSpan is the count of admission orders after Order that this entry keeps for itself:
	// the snapshot operations a backup-now takes under its own admission (see backup_snapshot.go).
	OrderSpan      uint64            `json:"order_span,omitempty"`
	Command        *protocol.Command `json:"command,omitempty"`
	ResolvedCPU    *protocol.VMCPU   `json:"resolved_cpu,omitempty"`
	ResolveCPU     bool              `json:"resolve_cpu,omitempty"`
	Status         string            `json:"status"`
	Error          string            `json:"error,omitempty"`
	RequestedAt    time.Time         `json:"requested_at"`
	ObservedAt     time.Time         `json:"observed_at"`
	Acknowledged   bool              `json:"acknowledged"`
	PeerDispatched bool              `json:"peer_dispatched,omitempty"`
	// Released marks a clone that has read its copy from its source VM (cloneReleased): until it
	// settles it only follows its registration, and no longer holds the VM.
	Released bool `json:"released,omitempty"`
	// A not-started marker is cleared durably before join execution; old entries lack it.
	// An abandoned entry remains terminal even if a delayed Controller response arrives.
	JoinAbandoned  bool `json:"join_abandoned,omitempty"`
	JoinNotStarted bool `json:"join_not_started,omitempty"`
}
type State struct {
	Controller           string `json:"controller"`
	ControllerServerName string `json:"controller_server_name,omitempty"`
	TrustPEM             string `json:"trust_pem"`
	// Identity is host-owned. HostID is set once a Controller has accepted it and is the
	// enrolled marker; PendingHostID holds the UUID this host generated before its first
	// enrollment so retries present the same one. ClusterID and ClusterName are generated with it
	// (this host is its cluster's master) and presented unchanged to every Controller, including
	// a replacement one.
	HostID         string                  `json:"host_id"`
	PendingHostID  string                  `json:"pending_host_id,omitempty"`
	ClusterID      string                  `json:"cluster_id,omitempty"`
	ClusterName    string                  `json:"cluster_name,omitempty"`
	KeyPEM         string                  `json:"key_pem"`
	CSRPEM         string                  `json:"csr_pem"`
	CertificatePEM string                  `json:"certificate_pem"`
	PendingKeyPEM  string                  `json:"pending_key_pem,omitempty"`
	PendingCSRPEM  string                  `json:"pending_csr_pem,omitempty"`
	Sequence       uint64                  `json:"sequence"`
	LastOrder      uint64                  `json:"last_order,omitempty"`
	Journal        map[string]JournalEntry `json:"journal"`
}

const sequenceLeaseStride uint64 = 1000

func journalEntryEndOrder(entry JournalEntry) uint64 {
	return entry.Order + min(entry.OrderSpan, math.MaxUint64-entry.Order)
}

type Store struct {
	mapApps              atomic.Pointer[appsUsage]
	dir                  string
	lock                 *os.File
	clusterStorageAccess map[string]map[string]protocol.ClusterStorageAccess
	// storageMonitor is Run's live access observer, shared so a peer reply is as fresh as a report.
	storageMonitor    atomic.Pointer[vmhost.StorageMonitor]
	beforePublish     func() error // test-only deterministic pre-rename failure hook
	memberInventoryMu sync.Mutex
	convergenceMu     sync.Mutex
	convergence       *clusterConvergenceRecord
	convergenceLoaded bool
	afterPublish      func() error // test-only deterministic post-rename failure hook
	reportSeq         uint64
	leasedSeq         uint64
	State             State
}

// publishedStateError means state.json was atomically renamed before the
// durability confirmation failed. The current process must not revert its
// in-memory State to the old value: the new file is already visible, while a
// crash can still require retrying from the previously persisted pending state.
type publishedStateError struct{ err error }

func (e *publishedStateError) Error() string {
	return "state was published but durability is uncertain; recheck host status: " + e.err.Error()
}
func (e *publishedStateError) Unwrap() error { return e.err }

func stateWasPublished(err error) bool {
	var published *publishedStateError
	return errors.As(err, &published)
}

// stateGroups are the subfolders that group the agent's records by area. Records are written
// only into an existing folder, so OpenStore creates them.
var stateGroups = []string{"cluster", "backup", "network", "zfs", "retired"}

func makeStateGroups(dir string) error {
	for _, name := range stateGroups {
		if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	return syncBackupDirectory(dir)
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("state directory must be a real directory with permissions 0700")
	}
	fd, err := syscall.Open(filepath.Join(dir, "lock"), syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	lock := os.NewFile(uintptr(fd), "lock")
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("another agent process owns the state directory")
	}
	if err = makeStateGroups(dir); err != nil {
		lock.Close()
		return nil, err
	}
	s := &Store{dir: dir, lock: lock, clusterStorageAccess: map[string]map[string]protocol.ClusterStorageAccess{}, State: State{Journal: map[string]JournalEntry{}}}
	path := filepath.Join(dir, "state.json")
	if info, err = os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			s.Close()
			return nil, errors.New("state.json must be a regular private file")
		}
		data, e := os.ReadFile(path)
		if e != nil {
			s.Close()
			return nil, e
		}
		if e = json.Unmarshal(data, &s.State); e != nil {
			s.Close()
			return nil, fmt.Errorf("invalid agent state: %w", e)
		}
	} else if !os.IsNotExist(err) {
		s.Close()
		return nil, err
	}
	if s.State.Journal == nil {
		s.State.Journal = map[string]JournalEntry{}
	}
	s.reportSeq = s.State.Sequence
	s.leasedSeq = s.State.Sequence
	return s, nil
}

// nextReportSequence allocates the next strictly increasing report sequence for
// ReportRequest. Durable state.json holds the leased ceiling (advancing in
// sequenceLeaseStride increments) so idle heartbeats do not rewrite disk while
// crash/restart remains strictly monotonic against the Controller's sequence gate.
func (s *Store) nextReportSequence() (seq uint64, needSave bool, rollback func(), err error) {
	if s.State.Sequence != s.leasedSeq {
		s.reportSeq = s.State.Sequence
		s.leasedSeq = s.State.Sequence
	}
	if s.reportSeq >= math.MaxInt64 {
		return 0, false, nil, errors.New("report sequence exhausted")
	}
	prevReport, prevState, prevLeased := s.reportSeq, s.State.Sequence, s.leasedSeq
	next := s.reportSeq + 1
	if next > s.State.Sequence {
		ceiling := uint64(math.MaxInt64)
		if next <= uint64(math.MaxInt64)-(sequenceLeaseStride-1) {
			ceiling = next + sequenceLeaseStride - 1
		}
		s.State.Sequence = ceiling
		s.leasedSeq = ceiling
		needSave = true
	}
	s.reportSeq = next
	rollback = func() {
		s.reportSeq = prevReport
		s.State.Sequence = prevState
		s.leasedSeq = prevLeased
	}
	return next, needSave, rollback, nil
}
func (s *Store) Close() error { return s.lock.Close() }
func (s *Store) Save() error {
	data, err := json.Marshal(s.State)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".state-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if s.beforePublish != nil {
		if err = s.beforePublish(); err != nil {
			return err
		}
	}
	if err = os.Rename(name, filepath.Join(s.dir, "state.json")); err != nil {
		return err
	}
	if s.afterPublish != nil {
		if err = s.afterPublish(); err != nil {
			return &publishedStateError{err: err}
		}
	}
	d, err := os.Open(s.dir)
	if err != nil {
		return &publishedStateError{err: err}
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return &publishedStateError{err: err}
	}
	return nil
}

// newUUID returns a random version 4 UUID in canonical lowercase form.
func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
func newKey() (string, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{}}, key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})), nil
}
