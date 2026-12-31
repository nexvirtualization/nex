// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	localHostPowerReceiptPrefix = "local:"
	localHostPowerPreparing     = "preparing"
)

var ErrHostPowerInProgress = errors.New("another host power request is already in progress")

// LocalHostPowerConflict lets a local operator retry an orphaned preparation.
type LocalHostPowerConflict struct {
	RequestID  string `json:"request_id"`
	Action     string `json:"action"`
	RunningVMs string `json:"running_vms"`
}

func (*LocalHostPowerConflict) Error() string { return ErrHostPowerInProgress.Error() }
func (*LocalHostPowerConflict) Unwrap() error { return ErrHostPowerInProgress }

var localHostPowerWorkers = map[string]bool{} // guarded by hostPowerTargetMu

type hostPowerDispatchEvidence struct {
	ID, Stage string
}

func readHostPowerReceipt(dir string) (hostPowerReceipt, error) {
	var receipt hostPowerReceipt
	b, err := os.ReadFile(filepath.Join(dir, "host-power-dispatch.json"))
	if errors.Is(err, os.ErrNotExist) {
		return receipt, nil
	}
	if err != nil {
		return receipt, err
	}
	err = json.Unmarshal(b, &receipt)
	return receipt, err
}

func writeHostPowerReceipt(dir string, receipt hostPowerReceipt) error {
	b, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(filepath.Join(dir, "host-power-dispatch.json"), b, 0600)
}

// ReserveLocalHostPower claims the current boot and assigns one worker. An exact request can
// resume a preparing receipt after its worker exits. Other exact replays return a nil worker.
func ReserveLocalHostPower(s *Store, requestID, input string, check func() error) (*LocalHostPowerReservation, error) {
	hostPowerTargetMu.Lock()
	defer hostPowerTargetMu.Unlock()
	bootID, err := clusterVMAutostartBootID()
	if err != nil {
		return nil, err
	}
	receipt, err := readHostPowerReceipt(s.dir)
	if err != nil {
		return nil, err
	}
	// Cluster operation IDs and console request IDs cannot contain colons.
	id := localHostPowerReceiptPrefix + requestID + ":" + input
	working := localHostPowerWorkers[s.dir]
	if working || receipt.BootID == bootID && receipt.Stage != "failed" {
		if receipt.ID != id {
			if !working && receipt.Stage == localHostPowerPreparing {
				key, local := strings.CutPrefix(receipt.ID, localHostPowerReceiptPrefix)
				requestID, input, hasInput := strings.Cut(key, ":")
				action, guests, hasPolicy := strings.Cut(input, "/")
				if local && hasInput && hasPolicy {
					return nil, &LocalHostPowerConflict{RequestID: requestID, Action: action, RunningVMs: guests}
				}
			}
			return nil, ErrHostPowerInProgress
		}
		if receipt.Stage != localHostPowerPreparing || working {
			return nil, nil
		}
		// The durable local reservation already won admission on this boot.
	} else if err = checkLocalHostPowerAuthority(s, bootID); err != nil {
		return nil, err
	}
	if err = check(); err != nil {
		return nil, err
	}
	if receipt.BootID != bootID || receipt.Stage == "failed" {
		// A local action on a new boot can arrive before the master observes its own dispatch.
		previous := receipt.PreviousCluster
		if receipt.ID != "" && !strings.HasPrefix(receipt.ID, localHostPowerReceiptPrefix) {
			previous = hostPowerDispatchEvidence{ID: receipt.ID, Stage: receipt.Stage}
		}
		receipt = hostPowerReceipt{ID: id, BootID: bootID, Stage: localHostPowerPreparing, PreviousCluster: previous}
		if err = writeHostPowerReceipt(s.dir, receipt); err != nil {
			return nil, err
		}
	}
	localHostPowerWorkers[s.dir] = true
	return &LocalHostPowerReservation{dir: s.dir, receipt: receipt}, nil
}

type LocalHostPowerReservation struct {
	dir     string
	receipt hostPowerReceipt
}

// Run prepares the host and durably crosses the dispatch boundary before invoking the actuator.
// A lost actuator result leaves dispatching in place so the same boot cannot repeat the action.
func (p *LocalHostPowerReservation) Run(ctx context.Context, prepare func(context.Context), actuate func(context.Context) error) error {
	defer func() {
		hostPowerTargetMu.Lock()
		delete(localHostPowerWorkers, p.dir)
		hostPowerTargetMu.Unlock()
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	prepare(ctx)
	save := func(from, to string) error {
		hostPowerTargetMu.Lock()
		defer hostPowerTargetMu.Unlock()
		current, err := readHostPowerReceipt(p.dir)
		if err != nil {
			return err
		}
		expected := p.receipt
		expected.Stage = from
		if current != expected {
			return errors.New("local host power receipt changed")
		}
		if from == localHostPowerPreparing && ctx.Err() != nil {
			return ctx.Err()
		}
		current.Stage = to
		return writeHostPowerReceipt(p.dir, current)
	}
	if err := save(localHostPowerPreparing, "dispatching"); err != nil {
		return err
	}
	err := actuate(ctx)
	if err == nil {
		return save("dispatching", "accepted")
	}
	if ctx.Err() != nil {
		return err
	}
	return errors.Join(err, save("dispatching", "failed"))
}

func checkLocalHostPowerAuthority(s *Store, bootID string) error {
	if s.State.HostID == "" {
		return nil
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.ClusterID == "" {
		return err
	}
	if err = state.Membership.Valid(); err != nil {
		return err
	}
	member, ok := clusterMemberByID(maintenanceMembershipFor(s, state.Membership), s.State.HostID)
	if ok && member.Power != nil && member.Power.BootID == bootID && member.Power.Active() {
		return ErrHostPowerInProgress
	}
	return nil
}
