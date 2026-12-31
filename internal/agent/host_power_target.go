// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const hostPowerPeerPath = "/api/v1/cluster/host-power"
const hostPowerPreparePeerPath = hostPowerPeerPath + "/prepare"

type hostPowerTargetMode uint8

const (
	hostPowerBoot hostPowerTargetMode = iota
	hostPowerWorkloads
	hostPowerReserveState
)

var errHostPowerCompatibility = errors.New("host power requires compatible Core images in every boot slot")

var prepareHostPowerState = func(ctx context.Context, _ *Store) error {
	updater, ok := currentImageUpdater().(interface{ PrepareHostPower(context.Context) error })
	if !ok {
		return errHostPowerCompatibility
	}
	return updater.PrepareHostPower(ctx)
}

var checkHostPowerState = func(ctx context.Context) error {
	updater, ok := currentImageUpdater().(interface{ CheckHostPower(context.Context) error })
	if !ok {
		return errHostPowerCompatibility
	}
	return updater.CheckHostPower(ctx)
}

func requireReplicatedHostPowerState(s *Store, membership protocol.ClusterMembership) error {
	if !clusterHasHostPower(membership) {
		return nil
	}
	if info, err := os.Lstat(filepath.Join(s.dir, nexupdate.HostPowerStateMarker)); err == nil && info.Mode().IsRegular() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return prepareHostPowerState(ctx, s)
}

type hostPowerTargetStatus struct {
	BootID           string   `json:"boot_id"`
	Running          []string `json:"running,omitempty"`
	VMsKnown         bool     `json:"vms_known"`
	DispatchID       string   `json:"dispatch_id,omitempty"`
	Stage            string   `json:"stage,omitempty"`
	Message          string   `json:"message,omitempty"`
	LocalPowerActive bool     `json:"local_power_active,omitempty"`
}

type hostPowerReceipt struct {
	ID, BootID, Stage string
	PreviousCluster   hostPowerDispatchEvidence `json:",omitzero"`
}

var (
	hostPowerTargetMu sync.Mutex
	hostPowerStopApps = vmhost.StopAppsForHostPower
	hostPowerActuate  = func(ctx context.Context, action string) error {
		verb := "poweroff"
		if action == "reboot" || action == "force-reboot" {
			verb = "reboot"
		}
		if strings.HasPrefix(action, "force-") {
			return nexupdate.Command(ctx, "systemctl", "--force", verb).Run()
		}
		return nexupdate.Command(ctx, "systemctl", "--no-block", verb).Run()
	}
)

func localHostPower(ctx context.Context, s *Store, master string, request *protocol.HostPower, readVMs bool) (hostPowerTargetStatus, error) {
	hostPowerTargetMu.Lock()
	defer hostPowerTargetMu.Unlock()
	var out hostPowerTargetStatus
	var err error
	out.BootID, err = clusterVMAutostartBootID()
	if err != nil {
		return out, err
	}
	receipt, err := readHostPowerReceipt(s.dir)
	if err != nil {
		return out, err
	}
	if request == nil {
		if readVMs {
			out.Running, err = clusterUpdateGuestOps(s).Running(ctx)
			out.VMsKnown = err == nil
		}
		out.DispatchID, out.Stage = receipt.ID, receipt.Stage
		if strings.HasPrefix(receipt.ID, localHostPowerReceiptPrefix) {
			out.DispatchID, out.Stage = receipt.PreviousCluster.ID, receipt.PreviousCluster.Stage
			out.LocalPowerActive = receipt.BootID == out.BootID && receipt.Stage != "failed"
		}
		return out, nil
	}
	if request.Valid(s.State.HostID) != nil || !nexupdate.ValidRequestID(request.ID) {
		return out, errors.New("invalid target or host power request")
	}
	if request.BootID != out.BootID {
		return out, nil
	}
	if err = checkHostPowerAuthority(s, master, request); err != nil {
		return out, err
	}
	if receipt.ID != request.ID && receipt.BootID == out.BootID && receipt.Stage != "failed" {
		out.Stage, out.Message = "failed", "Another power action is already running on this host."
		return out, nil
	}
	if request.Stage == "drain" && !request.Forced() {
		return drainHostPowerGuests(ctx, s, request.ID, out)
	}
	if request.Stage != "dispatch" {
		return out, errors.New("invalid host power phase")
	}

	if receipt.ID == request.ID {
		out.DispatchID, out.Stage = receipt.ID, receipt.Stage
		return out, nil
	}
	persist := func() error { return nil }
	release := func() {}
	if !request.Forced() {
		if update := currentImageUpdater(); update != nil {
			status, err := update.Status(ctx)
			if err != nil {
				return out, err
			}
			if status.Running || status.Phase == nexupdate.PhaseArmed {
				out.Stage, out.Message = "failed", "An update on this host controls its next restart."
				return out, nil
			}
		}
		out.Running, err = clusterUpdateGuestOps(s).Running(ctx)
		if err != nil || len(out.Running) > 0 {
			return out, err
		}
		persist, release, err = hostPowerStopApps(ctx)
		if err != nil {
			if errors.Is(err, vmhost.ErrAppVolumeBusy) {
				out.Message = "Waiting for local application work to finish."
				return out, nil
			}
			if ctx.Err() != nil {
				return out, err
			}
			out.Stage, out.Message = "failed", "Docker did not stop. The host was left on."
			return out, nil
		}
		// Docker can take longer to stop than the master waits for this answer. Finish the
		// dispatch anyway, within its own limit: the receipt answers the master's retry as after
		// a lost reply, and Docker is not started again only to be stopped on the next attempt.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		// Recheck VMs after the app stop, as a start admitted before maintenance could have
		// completed while Docker was stopping.
		out.Running, err = clusterUpdateGuestOps(s).Running(ctx)
		if err != nil || len(out.Running) > 0 {
			release()
			return out, err
		}
	}
	save := func(stage string) error {
		return writeHostPowerReceipt(s.dir, hostPowerReceipt{ID: request.ID, BootID: out.BootID, Stage: stage})
	}
	if err = ctx.Err(); err != nil {
		release()
		return out, err
	}
	if err = checkHostPowerAuthority(s, master, request); err != nil {
		release()
		return out, err
	}
	if err = save("dispatching"); err != nil {
		release()
		return out, err
	}
	if err = persist(); err != nil {
		release()
		return out, errors.Join(err, save("failed"))
	}
	// A killed agent or lost reply after this point is ambiguous. In the same boot the
	// receipt prevents retrying a disruptive action that may already have reached systemd, so
	// systemd is always asked, with its own limit, whatever time the steps above left.
	actuating, stopActuating := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer stopActuating()
	if err = hostPowerActuate(actuating, request.Request.Action); err != nil {
		if actuating.Err() != nil {
			return out, err
		}
		release()
		if err = save("failed"); err != nil {
			return out, err
		}
		out.Stage, out.Message = "failed", "The host refused the power action."
		return out, nil
	}
	if err = save("accepted"); err != nil {
		return out, err
	}
	out.Stage = "accepted"
	return out, nil
}

func checkHostPowerAuthority(s *Store, master string, request *protocol.HostPower) error {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	if state.Membership.Valid() != nil || state.Membership.MasterHostID != master {
		return errors.New("the cluster master changed before host power dispatch")
	}
	if err := clusterAuthorityWritable(state); err != nil {
		return err
	}
	if state.Transfer != nil && state.Transfer.Role == "ejected" && !clusterTransferTerminal(state.Transfer.Stage) {
		return errors.New("this host is leaving the cluster")
	}
	member, ok := clusterMemberByID(maintenanceMembershipFor(s, state.Membership), s.State.HostID)
	if !ok || member.Status != "ready" || member.Power == nil || member.Power.ID != request.ID || member.Power.BootID != request.BootID ||
		member.Power.Request != request.Request || member.Power.Stage != request.Stage || !request.Forced() && !member.Maintenance {
		return errors.New("the target has not accepted this power request in its authority record")
	}
	return nil
}

func drainHostPowerGuests(ctx context.Context, s *Store, operation string, out hostPowerTargetStatus) (hostPowerTargetStatus, error) {
	guests := clusterUpdateGuestOps(s)
	running, err := guests.Running(ctx)
	out.Running = running
	if err != nil || len(running) == 0 {
		return out, err
	}
	applied, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(ctx)
	if applied == nil || !managedVMChecksReady(checks) {
		return out, errors.New("the local VM ownership record is unavailable")
	}
	managed := map[string]bool{}
	for _, vm := range applied.VMs {
		managed[vm.ID] = true
	}
	for _, id := range running {
		if managed[id] {
			err = guests.Shutdown(ctx, clusterUpdateOpID(operation, id), id)
		} else {
			err = vmhost.ShutdownUnmanagedVM(ctx, id)
		}
		if err != nil {
			out.Message = clusterEvacuationText(err.Error())
		}
	}
	return out, nil
}

func hostPowerPeer(s *Store, w http.ResponseWriter, r *http.Request) {
	master, err := AuthenticateClusterMaster(s, r)
	if err != nil {
		http.Error(w, "host power peer rejected", http.StatusUnauthorized)
		return
	}
	if r.URL.Path == hostPowerPreparePeerPath {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := prepareHostPowerState(r.Context(), s); err != nil {
			http.Error(w, errHostPowerCompatibility.Error(), http.StatusConflict)
			return
		}
	}
	var request *protocol.HostPower
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		if r.URL.Path != hostPowerPreparePeerPath {
			request = &protocol.HostPower{}
			if decodeClusterUpdateJSON(r.Body, request) != nil || request.Valid(s.State.HostID) != nil || !nexupdate.ValidRequestID(request.ID) {
				http.Error(w, "invalid host power request", http.StatusBadRequest)
				return
			}
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	readVMs := r.URL.Path != hostPowerPreparePeerPath && r.URL.Query().Get("boot_only") != "true"
	out, err := localHostPower(r.Context(), s, master.HostID, request, readVMs)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	writeClusterUpdateJSON(w, out)
}

func callHostPowerTarget(ctx context.Context, s *Store, member protocol.ClusterMember, request *protocol.HostPower, mode hostPowerTargetMode) (hostPowerTargetStatus, error) {
	var out hostPowerTargetStatus
	if member.HostID == s.State.HostID {
		if mode == hostPowerReserveState {
			if err := prepareHostPowerState(ctx, s); err != nil {
				return out, err
			}
		}
		return localHostPower(ctx, s, s.State.HostID, request, mode == hostPowerWorkloads)
	}
	client, err := clusterTransferClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return out, err
	}
	defer client.CloseIdleConnections()
	endpoint := strings.TrimRight(member.PeerOrigin, "/") + hostPowerPeerPath
	var req *http.Request
	switch {
	case mode == hostPowerReserveState:
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/prepare", nil)
	case request == nil:
		if mode == hostPowerBoot {
			endpoint += "?boot_only=true"
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	default:
		var body []byte
		body, err = json.Marshal(request)
		if err != nil {
			return out, err
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	}
	if err != nil {
		return out, err
	}
	if request != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	err = doClusterUpdate(client, req, member.HostID, &out)
	return out, err
}
