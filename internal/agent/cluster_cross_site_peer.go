// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Two peer routes serve a cross-site move, both under /api/v1/cluster/cross-site/:
//
//   - step: the cluster master asks one of its own hosts to do a native part of the move (stop the
//     guest, send its disks, release it, install what arrived). Authenticated like every master to
//     host step, by the cluster's own mutual TLS.
//   - transfers/{id}/{status|files|commit|cancel}: the source master asks the destination master.
//     The two clusters share no CA, so this route takes no client certificate: it authenticates by
//     the bearer token the destination issued when it accepted the transfer, compared in constant
//     time against the SHA-256 it stored, and the source pins each destination host's TLS
//     certificate. Any destination member answers; only the master acts, the others name it.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	crossSiteStepLimit    = 8 << 20
	crossSiteControlLimit = 64 << 20
)

// crossSiteStep is one master to host step of a cross-site move. Step is, on the source's owner
// host, prepare, stop, export, send, status, abort, release or cleanup, and on the destination's
// target host plan, reserve, receipts, import-begun, install, install-snapshots, import-undone,
// start, finish or discard. Extras
// are the firmware copies the VM's snapshot points keep (prepare, export); Cleanup is, for cleanup,
// every path of the source copy beside the chains; Installs are the firmware copies the target
// builds from what the data plane staged (install-snapshots). ExpiredOnly makes a discard abort
// only a reservation that has expired on the target, or none. Renew makes a reserve only renew a
// reservation the target holds. import-begun and import-undone mark, and clear, ImportAttempt, an
// import of what the transfer received on the target host (markDiskTransferImport).
type crossSiteStep struct {
	Step          string                            `json:"step"`
	OperationID   string                            `json:"operation_id"`
	TransferID    string                            `json:"transfer_id,omitempty"`
	VMID          string                            `json:"vm_id"`
	Spec          *protocol.VMCreateSpec            `json:"spec,omitempty"`
	Layout        *vmhost.MigrationLayout           `json:"layout,omitempty"`
	Chains        [][]string                        `json:"chains,omitempty"`
	Extras        []crossSiteExtra                  `json:"extras,omitempty"`
	Cleanup       []string                          `json:"cleanup,omitempty"`
	Installs      []crossSiteInstall                `json:"installs,omitempty"`
	Files         []crossSiteSendFile               `json:"files,omitempty"`
	Endpoint      *protocol.CrossSiteEndpoint       `json:"endpoint,omitempty"`
	Targets       []protocol.CrossSiteFileTarget    `json:"targets,omitempty"`
	SourceFiles   []protocol.CrossSiteFile          `json:"source_files,omitempty"`
	Artifacts     []protocol.BackupFirmwareArtifact `json:"artifacts,omitempty"`
	SourceCPU     string                            `json:"source_cpu,omitempty"`
	ExpiresAt     time.Time                         `json:"expires_at,omitempty"`
	Running       bool                              `json:"running,omitempty"`
	ExpiredOnly   bool                              `json:"expired_only,omitempty"`
	Renew         bool                              `json:"renew,omitempty"`
	ImportAttempt string                            `json:"import_attempt,omitempty"`
	// HistoryNativeSHA256 is, on an export, the native digest of the snapshot history the source
	// master holds and the move carries; the owner refuses when its points differ.
	HistoryNativeSHA256 string `json:"history_native_sha256,omitempty"`
}

// crossSiteExtra is a firmware copy a snapshot point keeps on the source host: where it is, which
// state it holds (nvram or tpm) and the point it belongs to.
type crossSiteExtra struct {
	Path  string `json:"path"`
	Kind  string `json:"kind"`
	Point string `json:"point"`
}

// crossSiteInstall is a firmware copy the target host builds at Target, in the form its storage
// keeps it in, from the neutral file the data plane staged under Name.
type crossSiteInstall struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Target string `json:"target"`
}

// crossSiteReply is a host's answer to a step. Token is the receiver's data credential, which
// only the destination master and the source master ever hold.
type crossSiteReply struct {
	Step          string                            `json:"step"`
	OperationID   string                            `json:"operation_id"`
	VMID          string                            `json:"vm_id"`
	State         string                            `json:"state,omitempty"`
	Layout        *vmhost.MigrationLayout           `json:"layout,omitempty"`
	Files         []crossSiteSendFile               `json:"files,omitempty"`
	Artifacts     []protocol.BackupFirmwareArtifact `json:"artifacts,omitempty"`
	CPUXML        string                            `json:"cpu_xml,omitempty"`
	Progress      *diskTransferProgress             `json:"progress,omitempty"`
	Receipts      map[int]string                    `json:"receipts,omitempty"`
	Storage       []vmhost.MigrationStorage         `json:"storage,omitempty"`
	SourceStorage []protocol.StorageRegistration    `json:"source_storage,omitempty"`
	Networks      []protocol.NetworkRegistration    `json:"networks,omitempty"`
	Token         string                            `json:"token,omitempty"`
	Targets       []protocol.CrossSiteFileTarget    `json:"targets,omitempty"`
	CPUVerdict    string                            `json:"cpu_verdict,omitempty"`
	CoreVersion   string                            `json:"core_version,omitempty"`
	Maintenance   bool                              `json:"maintenance,omitempty"`
	// Manifests, LiveNVRAM and LiveTPM answer install-snapshots: the manifest of each firmware copy
	// the target built, by its path, and where the VM's own variable store and TPM state will be.
	Manifests map[string]vmhost.SnapshotFirmwareManifest `json:"manifests,omitempty"`
	LiveNVRAM string                                     `json:"live_nvram,omitempty"`
	LiveTPM   string                                     `json:"live_tpm,omitempty"`
	// ExpiresAt answers a refused expired-only discard: the reservation's deadline on the target.
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	Error     string    `json:"error,omitempty"`
}

var errCrossSiteHostUnreachable = errors.New("cluster host did not answer")

// crossSiteHostCall runs one step on hostID: in process on the master itself, otherwise over the
// authenticated peer route. errCrossSiteHostUnreachable is no HTTP answer at all, never evidence
// about the guest; any other error is the host's own answer. A step that changes something first
// waits for every required member to hold the master's fence of this move.
func crossSiteHostCall(ctx context.Context, s *Store, membership protocol.ClusterMembership, hostID string, step crossSiteStep) (crossSiteReply, error) {
	switch step.Step {
	case "stop", "export", "send", "abort", "release", "install", "import-begun":
		if err := confirmClusterVMMigrationReplica(ctx, s, step.VMID, step.OperationID); err != nil {
			return crossSiteReply{}, err
		}
		current, err := Membership(s)
		if err != nil || !clusterVMMigrateMembershipProofRefresh(membership, current) {
			return crossSiteReply{}, errClusterVMMigrateReplica
		}
		membership = current
	}
	timeout := time.Minute
	switch step.Step {
	case "export", "install", "install-snapshots", "release", "cleanup", "reserve":
		timeout = 5 * time.Minute
	case "stop":
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if hostID == s.State.HostID {
		return crossSiteStepLocal(ctx, s, step)
	}
	member, ok := clusterMemberByID(membership, hostID)
	if !ok || member.PeerOrigin == "" {
		return crossSiteReply{}, errCrossSiteHostUnreachable
	}
	client, err := ClusterMemberPeerClient(s, member.PeerOrigin, hostID)
	if err != nil {
		return crossSiteReply{}, errCrossSiteHostUnreachable
	}
	defer client.CloseIdleConnections()
	client.Timeout = 0
	body, err := json.Marshal(step)
	if err != nil {
		return crossSiteReply{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterCrossSiteStepPath, bytes.NewReader(body))
	if err != nil {
		return crossSiteReply{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		var persistenceErr *clusterHostLivenessPersistenceError
		if errors.As(err, &persistenceErr) {
			return crossSiteReply{}, persistenceErr
		}
		return crossSiteReply{}, errCrossSiteHostUnreachable
	}
	defer response.Body.Close()
	var reply crossSiteReply
	decodeErr := json.NewDecoder(io.LimitReader(response.Body, crossSiteStepLimit)).Decode(&reply)
	if response.StatusCode == http.StatusConflict && decodeErr == nil && reply.Error != "" {
		return reply, errors.New(reply.Error)
	}
	if response.StatusCode != http.StatusOK || decodeErr != nil || reply.Step != step.Step || reply.OperationID != step.OperationID || reply.VMID != step.VMID {
		return crossSiteReply{}, fmt.Errorf("host %s answered the cross-site step %s without a usable reply (HTTP %d)", hostID, step.Step, response.StatusCode)
	}
	return reply, nil
}

// ClusterCrossSiteHandler serves both cross-site peer routes.
func ClusterCrossSiteHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == clusterCrossSiteStepPath:
			serveCrossSiteStep(s, w, r)
		case strings.HasPrefix(r.URL.Path, crossSiteTransferPath):
			serveCrossSiteControl(s, w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

func serveCrossSiteStep(s *Store, w http.ResponseWriter, r *http.Request) {
	if _, err := AuthenticateClusterMaster(s, r); err != nil {
		http.Error(w, "cluster master rejected", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var step crossSiteStep
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, crossSiteStepLimit)).Decode(&step) != nil {
		http.Error(w, "invalid cross-site step", http.StatusBadRequest)
		return
	}
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(10 * time.Minute))
	_ = controller.SetWriteDeadline(time.Now().Add(10 * time.Minute))
	reply, err := crossSiteStepLocal(r.Context(), s, step)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		reply.Error = placementError(err)
		w.WriteHeader(http.StatusConflict)
	}
	_ = json.NewEncoder(w).Encode(reply)
}

// crossSiteStepLocal runs one step on this host.
func crossSiteStepLocal(ctx context.Context, s *Store, step crossSiteStep) (crossSiteReply, error) {
	reply := crossSiteReply{Step: step.Step, OperationID: step.OperationID, VMID: step.VMID, CoreVersion: clusterVMCoreVersion}
	if !uuidLike(step.VMID) || !validClusterVMUpdateOperation(step.OperationID) {
		return reply, errors.New("invalid cross-site step")
	}
	host := crossSiteNative
	var err error
	switch step.Step {
	case "prepare":
		err = crossSitePrepareStep(ctx, s, step, &reply)
	case "stop":
		if err = localClusterVMBackupRefusal(s, step.VMID); err == nil {
			reply.State, err = crossSiteStopStep(ctx, s, step)
		}
	case "export":
		err = crossSiteExportStep(ctx, s, step, &reply)
	case "send":
		reply.Progress, err = crossSiteSendStep(ctx, s, step)
	case "status":
		reply.Progress, err = crossSiteStatusStep(s, step.TransferID)
	case "abort":
		// Mark the transfer aborted under its send gate before stopping any sender, so a send
		// paused before registering cannot register after the abort is acknowledged.
		if err = markCrossSiteTransferAborted(ctx, s, step.TransferID); err != nil {
			break
		}
		// A sender still draining may yet read the export and the VM's volumes.
		if err = crossSiteAbortTransfer(ctx, s, step.TransferID); err != nil {
			break
		}
		err = host.discardExport(s, step.TransferID)
		if step.Spec != nil {
			// A copy that read the VM's volumes holds them active; the stopped VM does not need them
			// active. With no hold this does nothing. The hold ends even when the release is
			// refused, which leaves the volumes held exclusively by this host, harmlessly.
			_ = host.abandon(ctx, s, *step.Spec)
		}
	case "release":
		if step.Spec == nil || step.Spec.ID != step.VMID {
			return reply, errors.New("invalid cross-site step")
		}
		err = host.release(ctx, s, step.OperationID, *step.Spec)
	case "cleanup":
		err = host.removeCopy(ctx, s, step.VMID, step.Chains, step.Cleanup)
		if err == nil {
			err = host.discardExport(s, step.TransferID)
		}
	case "plan":
		err = crossSitePlanStep(ctx, s, step, &reply)
	case "reserve":
		err = crossSiteReserveStep(ctx, s, step, &reply)
	case "receipts":
		reply.Progress, reply.Receipts, err = crossSiteReceiptsStep(s, step.TransferID)
	case "import-begun", "import-undone":
		err = crossSiteMarkImport(s, step.TransferID, step.ImportAttempt, step.Step == "import-begun")
	case "install":
		if step.Spec == nil || step.Layout == nil {
			return reply, errors.New("invalid cross-site step")
		}
		if len(step.Artifacts) != 0 {
			err = host.installFirmware(ctx, s, step.OperationID, step.TransferID, *step.Spec, *step.Layout, step.Artifacts, step.Running)
		}
	case "install-snapshots":
		if step.Spec == nil || step.Layout == nil {
			return reply, errors.New("invalid cross-site step")
		}
		err = crossSiteInstallSnapshotsStep(ctx, s, step, &reply)
	case "start":
		err = host.start(ctx, s, step.OperationID, step.VMID)
	case "finish":
		err = crossSiteFinishTransfer(s, step.TransferID)
	case "discard":
		// The reservation's abort removes what the transfer recorded making here: its files, the
		// firmware an interrupted commit installed and the snapshot copies it built.
		if step.ExpiredOnly {
			reply.ExpiresAt, err = crossSiteExpireTransfer(s, step.TransferID)
		} else {
			err = crossSiteAbortTransfer(ctx, s, step.TransferID)
		}
	default:
		return reply, errors.New("invalid cross-site step")
	}
	// The master acts on these refusals, and their words do not cross the peer route.
	switch {
	case errors.Is(err, errDiskTransferImporting):
		reply.State = crossSiteTargetImporting
	case errors.Is(err, errDiskTransferGone):
		reply.State = crossSiteTargetGone
	}
	return reply, err
}

// The State of a refused target step: a discard refused because an import of the transfer is marked,
// or a renewal of a reservation the target no longer holds.
const (
	crossSiteTargetImporting = "importing"
	crossSiteTargetGone      = "gone"
)

// crossSiteControlStatus is what the destination master answers about a transfer. A status answer
// also lists the destination's current members, so the source follows a membership that changed.
type crossSiteControlStatus struct {
	TransferID  string                     `json:"transfer_id"`
	Stage       string                     `json:"stage"`
	Committed   bool                       `json:"committed"`
	Version     int                        `json:"version"`
	CoreVersion string                     `json:"core_version,omitempty"`
	StartError  string                     `json:"start_error,omitempty"`
	Members     []protocol.CrossSiteMember `json:"members,omitempty"`
}

// crossSiteFilesRequest asks the destination to reserve the final sizes once the guest is off.
type crossSiteFilesRequest struct {
	Files []protocol.CrossSiteFile `json:"files"`
}

// crossSiteFilesReply carries the replaced reservation: files whose targets are unchanged and the
// receiver's fresh data token.
type crossSiteFilesReply struct {
	Receiver protocol.CrossSiteEndpoint     `json:"receiver"`
	Files    []protocol.CrossSiteFileTarget `json:"files"`
}

// crossSiteCommitRequest hands the destination master what it needs to own the VM.
type crossSiteCommitRequest struct {
	Version           int                                     `json:"version"`
	Layout            vmhost.MigrationLayout                  `json:"layout"`
	Artifacts         []protocol.BackupFirmwareArtifact       `json:"artifacts,omitempty"`
	Snapshots         []protocol.ClusterVMSnapshot            `json:"snapshots,omitempty"`
	History           *protocol.ClusterVMSnapshotHistory      `json:"history,omitempty"`
	HistoryItems      []protocol.ClusterVMSnapshotHistoryBlob `json:"history_items,omitempty"`
	DetectedOS        *protocol.DetectedOS                    `json:"detected_os,omitempty"`
	Autostart         bool                                    `json:"autostart"`
	WasRunning        bool                                    `json:"was_running"`
	SourceCoreVersion string                                  `json:"source_core_version,omitempty"`
}

// crossSiteRefusal is the destination's definite refusal: retrying the same request cannot change it.
type crossSiteRefusal struct {
	code    int
	message string
}

func (e *crossSiteRefusal) Error() string { return e.message }

func refuseCrossSite(code int, message string) *crossSiteRefusal {
	return &crossSiteRefusal{code: code, message: message}
}

func serveCrossSiteControl(s *Store, w http.ResponseWriter, r *http.Request) {
	transferID, op, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, crossSiteTransferPath), "/")
	if !ok || !protocol.ValidSnapshotOperationID(transferID) || op != "status" && op != "files" && op != "commit" && op != "cancel" {
		http.NotFound(w, r)
		return
	}
	wantMethod := http.MethodPost
	if op == "status" {
		wantMethod = http.MethodGet
	}
	if r.Method != wantMethod {
		w.Header().Set("Allow", wantMethod)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Only the master answers or changes a transfer: a host that is not holds an earlier term's
	// records. It names the master it knows, and the source asks there.
	membership, err := crossSiteMaster(s)
	if err != nil {
		answer := crossSiteRefusalBody{Error: crossSiteNotMasterText}
		if origin, pin, originErr := crossSiteHostOrigin(membership, s.State.HostID, membership.MasterHostID); originErr == nil && membership.MasterHostID != s.State.HostID {
			answer.Master = &protocol.CrossSiteMember{HostID: membership.MasterHostID, Origin: origin, PinSHA256: pin}
		}
		writeCrossSiteAnswer(w, http.StatusServiceUnavailable, answer)
		return
	}
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	in, found, err := readCrossSiteIncoming(s, transferID)
	// An unknown transfer and a wrong token answer alike, so the route reveals nothing about which
	// transfers exist.
	if err != nil || !found || token == "" || subtle.ConstantTimeCompare([]byte(crossSiteTokenSHA256(token)), []byte(in.TokenSHA256)) != 1 {
		http.Error(w, "transfer credential rejected", http.StatusUnauthorized)
		return
	}
	if in.Abandoned {
		// Gone, not a conflict: the source reads a cancel's 409 as committed. With a commit sent it
		// stays sealed; without one the destination cannot hold the VM.
		writeCrossSiteRefusal(w, http.StatusGone, crossSiteAbandonedText(in))
		return
	}
	var out any
	if limit := crossSiteControlLimits[op]; limit != 0 {
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(time.Now().Add(limit))
		_ = controller.SetWriteDeadline(time.Now().Add(limit))
	}
	// Each change repeats the admission in the term that admitted it (crossSiteRecheck).
	term := membership.Generation
	crossSiteControlAdmitted(op)
	switch op {
	case "status":
		status := crossSiteStatusOf(in)
		status.Members = crossSiteMembers(membership, s.State.HostID)
		out = status
	case "files":
		var request crossSiteFilesRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, crossSiteStepLimit)).Decode(&request) != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		out, err = crossSiteReserveFinal(r.Context(), s, in, request.Files, term)
	case "commit":
		var request crossSiteCommitRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, crossSiteControlLimit)).Decode(&request) != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		out, err = crossSiteCommit(r.Context(), s, in, request, term)
	case "cancel":
		out, err = crossSiteCancelIncoming(r.Context(), s, in, term)
	}
	var refusal *crossSiteRefusal
	switch {
	case errors.As(err, &refusal):
		writeCrossSiteRefusal(w, refusal.code, refusal.message)
		return
	case err != nil:
		// Anything else is this master's own transient trouble: the source asks again.
		writeCrossSiteRefusal(w, http.StatusServiceUnavailable, placementError(err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

const crossSiteNotMasterText = "this host is not the destination cluster's master"

// crossSiteControlAdmitted runs once a control request was admitted in its term; tests hold it there.
var crossSiteControlAdmitted = func(string) {}

// crossSiteRefusalBody is the destination's refusal. Master is the master a member that is not
// names, when it knows one.
type crossSiteRefusalBody struct {
	Error  string                    `json:"error"`
	Master *protocol.CrossSiteMember `json:"master,omitempty"`
}

func writeCrossSiteRefusal(w http.ResponseWriter, code int, message string) {
	writeCrossSiteAnswer(w, code, crossSiteRefusalBody{Error: message})
}

func writeCrossSiteAnswer(w http.ResponseWriter, code int, answer crossSiteRefusalBody) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(answer)
}

// crossSiteStatusOf is the transfer's stage as the source sees it. Committed is saved only after the
// replicas hold the VM record, and cancelled is answered by cancel only after they hold it.
func crossSiteStatusOf(in crossSiteIncoming) crossSiteControlStatus {
	return crossSiteControlStatus{TransferID: in.TransferID, Stage: in.Stage, Committed: in.Stage == crossSiteCommitted,
		Version: protocol.CrossSiteTransferVersion, CoreVersion: clusterVMCoreVersion, StartError: in.StartError}
}

// crossSiteClient reaches another cluster's host, trusting exactly the TLS leaf certificate whose
// SHA-256 is pin and presenting no client certificate: the other cluster's CA does not know ours.
func crossSiteClient(pin string, timeout time.Duration) *http.Client {
	want, _ := hex.DecodeString(pin)
	config := &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The pin below replaces name and chain verification; the peer is addressed by IP.
		InsecureSkipVerify: true,
		VerifyConnection: func(c tls.ConnectionState) error {
			if len(c.PeerCertificates) == 0 {
				return errors.New("destination presented no certificate")
			}
			sum := sha256.Sum256(c.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return errors.New("destination certificate does not match its pin")
			}
			return nil
		},
	}
	// A host that is down is given up on in a bounded time, so the next destination host is asked.
	transport := &http.Transport{TLSClientConfig: config, DialContext: (&net.Dialer{Timeout: 15 * time.Second}).DialContext, TLSHandshakeTimeout: 15 * time.Second}
	return &http.Client{Timeout: timeout, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirects refused") }}
}

// crossSiteControlLimits is how long each control request may take once it reached the
// destination master: files and commit make its hosts work, and cancel waits for its push and the
// target's discard. The master's handler allows each as long, beyond the peer server's 30 seconds.
var crossSiteControlLimits = map[string]time.Duration{"cancel": 5 * time.Minute, "files": 20 * time.Minute, "commit": 20 * time.Minute}

// crossSiteFind bounds the search for the destination master, and crossSiteProbe each host's
// status answer in it, so a host that hangs costs one bound. crossSiteFallback rotates, per
// transfer, where the member fallback starts, so a host that hangs early in the list does not use
// up every search of a transfer, whatever other transfers ask; crossSiteForgetTransfer drops it
// when the move ends.
var (
	crossSiteFind     = 2 * time.Minute
	crossSiteProbe    = 20 * time.Second
	crossSiteFallback sync.Map // transfer ID -> *atomic.Uint32
)

// crossSiteHandovers bounds how often one control call follows a master change that a files,
// commit or cancel request found after its status probe.
const crossSiteHandovers = 3

// crossSiteControl calls the destination master's control route. It finds the master by asking
// each host for the transfer's status, first the host that last answered as master, then a master
// that a member names, then the other members; only the master is then sent op, with op's own
// time; when that request finds the host no longer master, the search goes on at the master it
// names, and then the hosts of the refreshed member list, each asked again. Each host must present
// its own pinned certificate before the request is sent, so a master is named only by a host that
// passed its pin, which a destination answer gave. accept keeps the host that answered as master and
// the member list its status answer carries. The error is only for no answer at all; a refusal
// comes back as the status and the destination's words.
func crossSiteControl(ctx context.Context, accept *protocol.CrossSiteAccept, op string, request, out any) (status int, message string, err error) {
	var body []byte
	if op != "status" {
		if body, err = json.Marshal(request); err != nil {
			return 0, "", err
		}
	}
	findBy := time.Now().Add(crossSiteFind)
	hosts := crossSiteSearchOrder(accept)
	// A host is the same host only with the same pin: a member re-keyed at its origin is asked again.
	asked := map[[2]string]bool{}
	answered, handovers := false, 0
	for i := 0; i < len(hosts) && len(asked) <= protocol.CrossSiteMaxMembers; i++ {
		host := hosts[i]
		if asked[[2]string{host.Origin, host.PinSHA256}] {
			continue
		}
		asked[[2]string{host.Origin, host.PinSHA256}] = true
		code, raw, callErr := crossSiteControlCall(ctx, host, accept, "status", nil, min(crossSiteProbe, time.Until(findBy)))
		if callErr != nil {
			if !answered && err == nil {
				err = callErr
			}
			continue
		}
		refusal := crossSiteRefusalOf(code, raw)
		if code == http.StatusServiceUnavailable && refusal.Error == crossSiteNotMasterText {
			answered, status, message, err = true, code, refusal.Error, nil
			if refusal.Master != nil && refusal.Master.Valid() == nil {
				hosts = slices.Insert(hosts, i+1, *refusal.Master)
			}
			continue
		}
		accept.Control.Origin, accept.Control.PinSHA256 = host.Origin, host.PinSHA256
		var probe crossSiteControlStatus
		if code == http.StatusOK && json.Unmarshal(raw, &probe) == nil && len(probe.Members) != 0 && protocol.ValidCrossSiteMembers(probe.Members) == nil {
			accept.Members = probe.Members
		}
		if op != "status" {
			if code, raw, err = crossSiteControlCall(ctx, host, accept, op, body, crossSiteControlLimits[op]); err != nil {
				return 0, "", err
			}
			refusal = crossSiteRefusalOf(code, raw)
			// The master changed since its status answer: search afresh within a new bound, from the
			// master it names, then the refreshed members, each asked again.
			if code == http.StatusServiceUnavailable && refusal.Error == crossSiteNotMasterText && handovers < crossSiteHandovers {
				answered, status, message, handovers, findBy = true, code, refusal.Error, handovers+1, time.Now().Add(crossSiteFind)
				hosts, asked, i = crossSiteSearchOrder(accept), map[[2]string]bool{}, -1
				if refusal.Master != nil && refusal.Master.Valid() == nil {
					hosts = slices.Insert(hosts, 0, *refusal.Master)
				}
				continue
			}
		}
		if code != http.StatusOK {
			return code, refusal.Error, nil
		}
		if out != nil && json.Unmarshal(raw, out) != nil {
			return code, "", fmt.Errorf("destination answered %s without a usable body", op)
		}
		return code, "", nil
	}
	return status, message, err
}

// crossSiteSearchOrder is where a search for the destination master asks: the host that last
// answered as master, then the members, starting where the transfer's rotation is.
func crossSiteSearchOrder(accept *protocol.CrossSiteAccept) []protocol.CrossSiteMember {
	members := slices.Clone(accept.Members)
	if len(members) > 1 {
		cursor, _ := crossSiteFallback.LoadOrStore(accept.TransferID, new(atomic.Uint32))
		start := int(cursor.(*atomic.Uint32).Add(1) % uint32(len(members)))
		members = append(members[start:], members[:start]...)
	}
	return append([]protocol.CrossSiteMember{{Origin: accept.Control.Origin, PinSHA256: accept.Control.PinSHA256}}, members...)
}

// crossSiteForgetTransfer drops what this process keeps in memory for a move that ended.
func crossSiteForgetTransfer(transferID string) {
	crossSiteFallback.Delete(transferID)
	crossSiteMembersAsked.Delete(transferID)
}

// crossSiteRefusalOf reads a control answer that is not a success as the destination's refusal.
func crossSiteRefusalOf(code int, raw []byte) crossSiteRefusalBody {
	var refusal crossSiteRefusalBody
	if code != http.StatusOK && (json.Unmarshal(raw, &refusal) != nil || refusal.Error == "") {
		refusal.Error = strings.TrimSpace(string(raw))
	}
	return refusal
}

// crossSiteControlCall sends one control request to one destination host, pinned to its certificate.
func crossSiteControlCall(ctx context.Context, host protocol.CrossSiteMember, accept *protocol.CrossSiteAccept, op string, body []byte, limit time.Duration) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	target := host.Origin + crossSiteTransferPath + accept.TransferID + "/" + op
	var req *http.Request
	var err error
	if body == nil {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	}
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accept.Control.Token)
	req.Header.Set("Content-Type", "application/json")
	client := crossSiteClient(host.PinSHA256, 0)
	defer client.CloseIdleConnections()
	response, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, crossSiteStepLimit))
	if err != nil {
		return 0, nil, err
	}
	return response.StatusCode, raw, nil
}
